"""Самопроверка кода: проверяет весь функционал программы на имитации серверов, без интернета и без настоящего Xray.

Запуск: python -m pult.selftest            (отчёт в консоль)
        python -m pult.selftest --json     (отчёт в JSON — так его читает «Проверка программы»)

Внимание: модуль подменяет части программы заглушками, поэтому его нельзя импортировать в работающую программу —
только запускать отдельным процессом.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import select
import subprocess
import shutil
import socket
import socketserver
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import threading
import time
import traceback
import urllib.request
import zipfile

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

for _k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(_k, None)

from pult import (autostart, certpin, diagnostics, dpi, engine as engmod, happ, hotspot, i18n, links, netutil, qr,  # noqa: E402
                  routing, services, share, subscription, tester, tray, tun, vps, xray)
from pult.webui import UIServer  # noqa: E402

RESULTS: list[dict] = []
MESSAGES: list[str] = []  # все сообщения для проверки перевода


def case(name: str):
    def deco(fn):
        def run():
            t0 = time.perf_counter()
            try:
                fn()
                RESULTS.append({"name": name, "ok": True, "ms": round((time.perf_counter() - t0) * 1000)})
            except AssertionError as exc:
                RESULTS.append({"name": name, "ok": False, "error": str(exc) or "проверка не прошла",
                                "trace": traceback.format_exc(limit=3)})
            except Exception as exc:
                RESULTS.append({"name": name, "ok": False, "error": f"{exc.__class__.__name__}: {exc}",
                                "trace": traceback.format_exc(limit=5)})
        run.__name__ = fn.__name__
        CASES.append(run)
        return run
    return deco


CASES: list = []


def check(cond, msg: str):
    if not cond:
        raise AssertionError(msg)


# ---------- имитация: веб-сервер, прокси-«серверы», ядро ----------

BIG = b"x" * (4 * 1024 * 1024)
SUB_LINKS = [
    "vless://11111111-1111-1111-1111-111111111111@fast.example:443?security=reality&pbk=K&sni=a.com&type=tcp"
    "#%F0%9F%87%B3%F0%9F%87%B1%20Fast",
    "vless://22222222-2222-2222-2222-222222222222@slow.example:443?security=reality&pbk=K&sni=a.com&type=xhttp"
    "&path=%2Fx#Slow",
    "trojan://pw@dead.example:443?sni=d#Dead",
    "hysteria://x@h.example:443#Hy2",  # Hysteria первой версии — не поддерживается
]
STUB = "vless://1b2c3d4e-0000-4000-8000-000000000001@45.12.0.1:443?security=none&type=tcp#Включите отправку HWID"


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body: bytes, headers=None):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionResetError, BrokenPipeError):
            pass  # проверка «идут ли данные» берёт первые 64 КБ и закрывает соединение

    def do_GET(self):
        path = self.path.split("://", 1)[1].split("/", 1)[1] if "://" in self.path else self.path.lstrip("/")
        path = "/" + path
        hwid = self.headers.get("x-hwid")
        if path.startswith("/generate_204"):
            return self._send(204, b"")
        if path.startswith("/big"):
            return self._send(200, BIG)
        if path.startswith("/sub"):
            body = base64.b64encode("\n".join(SUB_LINKS).encode())
            return self._send(200, body, {"subscription-userinfo": "upload=1048576; download=5368709120; "
                                                                   "total=53687091200; expire=1893456000",
                                          "profile-title": "base64:" + base64.b64encode("Мой VPN".encode()).decode()})
        if path.startswith("/hwid"):
            body = "\n".join(SUB_LINKS[:2]) if hwid else STUB
            return self._send(200, base64.b64encode(body.encode()))
        if path.startswith("/limit"):
            return self._send(200, base64.b64encode(STUB.encode()), {"x-hwid-max-devices-reached": "true"})
        if path.startswith("/html"):
            return self._send(200, b"<!doctype html><html>page</html>")
        if path.startswith("/captive"):
            if CAPTIVE["on"]:
                return self._send(302, b"", {"Location": "http://login.cafe.example/"})
            return self._send(204, b"")
        if path.startswith("/geo/"):  # списки сайтов: основной адрес «не открывается» (404), запасной — да
            if path.startswith("/geo/main/") and not self.headers.get("X-Fake-Proxy"):
                return self._send(404, b"")
            return self._send(200, b"G" * 20000)
        if path.startswith("/xray-api"):  # API GitHub исчерпал лимит запросов
            return self._send(403, b'{"message":"API rate limit exceeded"}')
        if path.startswith("/xray-page"):
            return self._send(302, b"", {"Location": "/xray/releases/tag/v26.12.1"})
        if path.startswith("/xray/releases/tag/"):
            return self._send(200, b"release page")
        if path.startswith("/rkn"):  # заглушка провайдера интернета вместо подписки
            if self.headers.get("X-Fake-Proxy"):  # через VPN — настоящая подписка
                return self._send(200, base64.b64encode("\n".join(SUB_LINKS).encode()))
            return self._send(200, "<html><body>Доступ к ресурсу ограничен по решению Роскомнадзора</body></html>".encode())
        if path.startswith("/403"):
            return self._send(403, b"no")
        if path.startswith("/doh"):  # защищённый DNS (RFC 8484): знает только «pinned…» и «*.example» серверов
            DOH_HITS.append(path)
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query).get("dns", [""])[0]
            wire = base64.urlsafe_b64decode(q + "=" * (-len(q) % 4))
            labels, i = [], 12
            while wire[i]:
                labels.append(wire[i + 1:i + 1 + wire[i]].decode())
                i += 1 + wire[i]
            name = ".".join(labels)
            ip = DOH_ANSWERS.get(name) or ("127.0.0.1" if name.startswith("pinned") else "")
            head = bytes.fromhex("00008180" if ip else "00008183") + b"\x00\x01" + (b"\x00\x01" if ip else b"\x00\x00") + b"\x00" * 4
            body = head + wire[12:i + 5]
            if ip:
                body += bytes.fromhex("c00c000100010000003c0004") + bytes(int(x) for x in ip.split("."))
            return self._send(200, body, {"Content-Type": "application/dns-message"})
        if path.startswith("/release/"):  # выпуск программы для автообновления
            body = RELEASE.get(path[9:])
            return self._send(200, body) if body is not None else self._send(404, b"")
        if path.startswith("/ads/"):  # списки рекламы: основной (по силе), всплывающие окна, российская реклама
            name = path[5:]
            if name == "broken":
                return self._send(500, b"")
            body = ADS_LISTS.get(name, "")
            return self._send(200, body.encode()) if body else self._send(404, b"")
        return self._send(302, b"", {"Location": "/x"})


RELEASE: dict = {}
DOH_HITS: list = []
CAPTIVE = {"on": False}
DOH_ANSWERS: dict = {}  # имя → адрес, который «знает» защищённый DNS


def _ot(rule: dict) -> str:
    """Куда ведёт правило; балансировщик мгновенного переключения — это тот же «через VPN»."""
    return rule.get("outboundTag") or ("proxy" if rule.get("balancerTag") == "failover" else "")


ADS_LISTS = {
    "main-multi": "# HaGeZi Multi Normal\n" + "\n".join(f"ads{i}.example-ads.net" for i in range(60))
                  + "\ndoubleclick.net\nad.doubleclick.net\n*.tracker.example\ncdn.allowed-ads.com\n"
                  + "yandex.ru\nwww.youtube.com\ni.imgur.com\nmanga-site.example\n",
    "main-light": "# light\n" + "\n".join(f"light{i}.example-ads.net" for i in range(60)) + "\n",
    "popups": "\n".join(f"pop{i}.popunder.example" for i in range(60)) + "\n0.0.0.0 popads.net\n",
    "threats": "\n".join(f"phish{i}.bad.example" for i in range(60)) + "\n",
    "ru": "! Title: AdGuard Russian filter\n" + "\n".join(f"||ru{i}.adnet.example^" for i in range(60))
          + "\n||yandex.ru^$third-party\n||an.yandex.ru^\n##.banner\n||site.example/ads/*\n",
    # списки «Монстра»: EasyList (разделы, $third-party только среди рекламных серверов, исключения), hosts, URLhaus
    "easylist": "[Adblock Plus 2.0]\n! *** easylist:easylist/easylist_general_block.txt ***\n"
                + "\n".join(f"||el{i}.ads-el.example^" for i in range(55))
                + "\n||thirdparty-only.example^$third-party\n##.ad-banner\n||el-site.example/banner/*\n"
                + "! *** easylist:easylist/easylist_adservers.txt ***\n||adserver-3p.example^$third-party\n"
                + "||popserver.example^$popup,third-party\n||scripty.example^$script,third-party\n"
                + "@@||ok-cdn.el0.ads-el.example^\n@@||el1.ads-el.example^$generichide\n",
    "ubo": "\n".join(f"||ubo{i}.ubo.example^$important" for i in range(55)) + "\n||ubo-x.example^$domain=a.com\n",
    "ruadlist": "\n".join(f"||ruad{i}.ruad.example^" for i in range(55)) + "\n",
    "easyprivacy": "! *** easylist:easyprivacy/easyprivacy_trackingservers.txt ***\n"
                   + "\n".join(f"||ep{i}.track.example^$third-party" for i in range(55)) + "\n",
    "ubo_privacy": "\n".join(f"||up{i}.privacy.example^" for i in range(55)) + "\n",
    "pgl": "# Peter Lowe\n" + "\n".join(f"127.0.0.1 pgl{i}.pgl.example" for i in range(55)) + "\n",
    "ru_counters": "\n".join(f"||cnt{i}.counter.example^" for i in range(55)) + "\n",
    "urlhaus": "\n".join(f"||mal{i}.malware.example^$document" for i in range(55)) + "\n||10.20.30.40^$document\n",
    "ubo_badware": "\n".join(f"||bw{i}.badware.example^" for i in range(55)) + "\n",
}


class _TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


WEB_SERVER = _TS(("127.0.0.1", 0), Web)
WEB = WEB_SERVER.server_address[1]
threading.Thread(target=WEB_SERVER.serve_forever, daemon=True).start()

BEHAVIOR: dict[int, str] = {}
DEAD: set[str] = set()


def _pipe(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 20)
            if not r:
                break
            for s in r:
                d = s.recv(65536)
                if not d:
                    return
                (b if s is a else a).sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


class FakeMetrics:
    """Страница метрик ядра (/debug/vars): счётчики трафика растут с каждым запросом, как у работающего Xray."""

    def __init__(self, port: int):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        owner = self
        self.hits = 0

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                owner.hits += 1
                n = owner.hits
                if self.path != "/debug/vars":
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps({"stats": {"outbound": {
                    "proxy": {"uplink": n * 1000, "downlink": n * 50000},
                    "mask@proxy": {"uplink": n, "downlink": n},
                    "direct": {"uplink": n * 10, "downlink": n * 900}}, "inbound": {}, "user": {}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


METRICS: dict = {}  # порт → FakeMetrics последнего запущенного ядра (для проверок)


class FakeProxy:
    """Ведёт себя как HTTP-вход Xray: принимает CONNECT/GET и пересылает на локальный веб-сервер."""

    def __init__(self, port: int):
        self.port = port
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.alive = True
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while self.alive:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d:
                    return
                buf += d
            head, rest = buf.split(b"\r\n\r\n", 1)
            method, target, _ = head.split(b"\r\n")[0].decode().split(" ", 2)
            beh = BEHAVIOR.get(self.port, "fast")
            if beh == "empty" and method != "CONNECT":
                c.close()  # «подключено, но пусто»: пинг (туннель) проходит, а загрузка данных — нет
                return
            if beh == "dead":
                if method == "CONNECT":
                    c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    c.recv(1000)
                c.close()
                return
            if beh == "slow":
                time.sleep(0.03)
            up = socket.create_connection(("127.0.0.1", WEB))
            if method == "CONNECT":
                c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if rest:
                    up.sendall(rest)
            else:
                path = "/" + target.split("://", 1)[1].split("/", 1)[1]
                # пометка «пришло через сервер VPN» — веб-сервер теста отвечает по-разному напрямую и через VPN
                up.sendall(head.replace(target.encode(), path.encode(), 1) + b"\r\nX-Fake-Proxy: 1\r\n\r\n" + rest)
            _pipe(c, up)
        except OSError:
            pass

    def stop(self):
        self.alive = False
        for fn in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.sock.close):
            try:
                fn()
            except OSError:
                pass


def _addr_behavior(addr: str, masked: bool = False, fp: str | None = "") -> str:
    if addr.startswith("bridge:"):  # ядро Xray ведёт в мост sing-box: работает, если работает сервер за мостом
        return BEHAVIOR.get(int(addr[7:] or 0), "dead")
    if addr in DEAD or addr == "dead.example":
        return "dead"
    if addr.startswith("fpblocked"):  # провайдер режет отпечаток Chrome (как в мае 2026)
        return "dead" if (fp or "chrome") == "chrome" else "fast"
    if addr.startswith("empty"):  # пинг есть, данных нет
        return "empty"
    if addr.startswith("dnsblocked"):  # имя сервера DNS провайдера не находит — работает только по адресу
        return "dead"
    if addr.startswith("dpiblocked"):  # такой сервер провайдер режет, пока нет маскировки
        return "fast" if masked else "dead"
    return "slow" if addr.startswith("slow") else "fast"


def install_fakes():
    def fake_check(paths, cfg, path=None, exe=None):
        json.dumps(cfg)  # конфиг должен сериализоваться
        if "allowInsecure" in json.dumps(cfg):
            return False, "allowInsecure больше не поддерживается ядром"  # как настоящий Xray с июня 2026
        return True, ""

    def fake_pin(host, port, sni, timeout=8.0):
        if host in DEAD or host == "dead.example":
            raise OSError("сервер не отвечает")
        return hashlib.sha256(f"{host}|{sni}".encode()).hexdigest()

    certpin.fetch = fake_pin

    def fake_start(self, config, config_path, wait_for, timeout=8.0, exe=None):
        self.stop()
        self.exe = exe or self.paths.xray
        self._fakes = []
        if "route" in config:  # мост sing-box: вход in{i} → выход out{i} (TUIC, AnyTLS) — поведение по адресу сервера
            SINGBOX_CONFIGS.append(config)
            obs = {o["tag"]: o for o in config["outbounds"]}
            for ib, rule in zip(config["inbounds"], config["route"]["rules"]):
                BEHAVIOR[ib["listen_port"]] = _addr_behavior(obs[rule["outbound"]].get("server", ""))
                self._fakes.append(FakeProxy(ib["listen_port"]))
            self.proc = None
            return
        addr, masked, fps = {}, {}, {}
        for ob in config["outbounds"]:
            st = ob.get("settings", {})
            lst = st.get("vnext") or st.get("servers") or [{}]
            addr[ob.get("tag")] = lst[0].get("address", "") or (st.get("address", "") if isinstance(st.get("address"), str)
                                                                 else "")  # Hysteria2: адрес прямо в settings
            if ob.get("protocol") == "wireguard":  # WARP: адрес сервера Cloudflare — в peers
                addr[ob.get("tag")] = (st.get("peers") or [{}])[0].get("endpoint", "").rsplit(":", 1)[0]
            if ob.get("protocol") == "socks" and lst[0].get("address") == "127.0.0.1":
                addr[ob.get("tag")] = f"bridge:{lst[0].get('port')}"  # сервер за мостом sing-box
            ss = ob.get("streamSettings") or {}
            masked[ob.get("tag")] = bool(ss.get("finalmask")) or \
                str((ss.get("sockopt") or {}).get("dialerProxy", "")).startswith("mask@")
            fps[ob.get("tag")] = xray.fingerprint_of(ob)
        rules = {r["inboundTag"][0]: r.get("outboundTag") or ("proxy" if r.get("balancerTag") else "")
                 for r in config["routing"]["rules"] if r.get("inboundTag")}
        for ib in config["inbounds"]:
            tag = rules.get(ib["tag"], "proxy")
            key = tag if tag in addr else "proxy"
            BEHAVIOR[ib["port"]] = _addr_behavior(addr.get(key, ""), masked.get(key, False), fps.get(key))
            self._fakes.append(FakeProxy(ib["port"]))
        listen = (config.get("metrics") or {}).get("listen", "")
        if listen and not FAKE_OLD_CORE.get("on"):
            m = FakeMetrics(int(listen.rsplit(":", 1)[1]))
            METRICS[m.srv.server_address[1]] = m
            self._fakes.append(m)
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False)
        self.proc = None

    def fake_stop(self):
        for fp in getattr(self, "_fakes", []):
            fp.stop()
        self._fakes = []

    counter = {"n": 0}

    def fake_stats(paths, port, exe=None):
        counter["n"] += 1
        STATSQUERY["n"] += 1
        n = counter["n"]
        return {"proxy": {"uplink": n * 1000, "downlink": n * 50000}, "direct": {"uplink": n * 10, "downlink": n * 900}}

    def fake_api(paths, port, args, exe=None):
        if args[0] == "ado":
            with open(args[1], encoding="utf-8") as f:
                obs = json.load(f)["outbounds"]
            new = obs[0]["settings"].get("vnext", obs[0]["settings"].get("servers", [{}]))[0].get("address", "")
            ss = obs[0].get("streamSettings") or {}
            masked = bool(ss.get("finalmask")) or str((ss.get("sockopt") or {}).get("dialerProxy", "")).startswith("mask@")
            for p, beh in list(BEHAVIOR.items()):
                if HEALTH_PORT.get("port") == p:
                    BEHAVIOR[p] = _addr_behavior(new, masked, xray.fingerprint_of(obs[0]))
        return True

    xray.check_config = fake_check
    tester.check_config = fake_check
    xray.XrayProcess.start = fake_start
    xray.XrayProcess.stop = fake_stop
    xray.XrayProcess.alive = lambda self: bool(getattr(self, "_fakes", []))
    xray.query_stats = fake_stats
    xray.api_command = fake_api
    xray.xray_version = lambda paths, exe=None: "selftest"
    tester.SPEED_URLS = [f"http://127.0.0.1:{WEB}/big"]
    tester.DATA_URLS = [f"http://127.0.0.1:{WEB}/big"]
    tester.DATA_TIMEOUT = 3.0
    netutil.DOH_SERVERS = [(f"http://127.0.0.1:{WEB}/doh", "", "")]  # защищённый DNS — местный, без интернета
    netutil.CAPTIVE_URL = f"http://127.0.0.1:{WEB}/captive"  # «страница входа» Wi-Fi — по команде теста
    # системный прокси Windows (например, работающий Enigma) не должен влиять на самопроверку
    netutil.system_proxy_url = lambda: None
    services.exit_info = lambda port: {"ip": "203.0.113.5", "loc": "NL", "error": ""}


HEALTH_PORT: dict = {}
SINGBOX_CONFIGS: list = []
FAKE_OLD_CORE: dict = {}
STATSQUERY: dict = {"n": 0}  # сколько раз скорость читали запуском «xray api statsquery»  # {"on": True} — ядро без страницы метрик (старая версия)


# ниже 32768: Linux раздаёт порты от 32768 исходящим соединениям — порт могли занять между выбором и запуском
_ENGINE_PORT = [27000]


def make_engine(tmp: str):
    os.makedirs(os.path.join(tmp, "bin"), exist_ok=True)
    open(os.path.join(tmp, "bin", "xray.exe" if sys.platform == "win32" else "xray"), "w").close()
    events: list[tuple[str, dict]] = []

    def notify(ev, **d):
        events.append((ev, d))
        if isinstance(d.get("text"), str):
            MESSAGES.append(d["text"])

    e = engmod.Engine(tmp, notify)
    # каждому движку — свои, ещё не выдававшиеся порты: фоновый поток движка из прошлой проверки
    # (переподключение, автоподбор) не займёт порт, который только что отдали новому движку
    socks, http = netutil.find_free_ports(2, _ENGINE_PORT[0])
    _ENGINE_PORT[0] = http + 1 if http < 27800 else 27000
    e.settings.update(ping_host=f"127.0.0.1:{WEB}", socks_port=socks,
                      http_port=http, system_proxy=False, autopilot=False,
                      stall_check=False,   # фоновая проверка «16 КБ» включается только в своём тесте
                      warp_fallback=False)  # запасной WARP (регистрация у Cloudflare) — только в своём тесте
    e.events = events
    e.conflicts_on = False  # 1.35: поиск чужого zapret и других VPN — в своём тесте
    e.awg_verify_on = False  # 1.35.1: проверка интернета через AmneziaWG — в своём тесте
    e.hot_apply_on = False  # 1.34: правка ядра на лету — в своём тесте (поддельное ядро не меняет поведение по API)
    e._fam_dht_loop_on = False  # «Семья» через сеть торрентов — без настоящей сети (свой тест зовёт family_dht_tick сам)
    # 1.29: роутер настоящей сети (на Windows в GitHub он есть) и настоящая очистка DNS — только в своём тесте:
    # остальные проверки памяти сети подменяют провайдера и ждут «другую сеть» именно от него
    e._net_local = lambda: ""
    e.flush_dns = lambda: False
    e.settings["awg_auto_engine"] = False  # не качать настоящий движок AmneziaWG в проверках (t_awg_engine включает сам)
    # 1.32: подбор обхода после автонастройки — не отдельной фоновой задачей (на Windows она качает настоящий zapret
    # и держит очередь занятой дольше, чем ждут проверки); t_auto_quick включает сам
    e.settings["dpi_bg_pick"] = False
    return e


def wait_idle(e, timeout=30):
    t0 = time.time()
    time.sleep(0.15)
    while e.is_busy() and time.time() - t0 < timeout:
        time.sleep(0.05)
    check(not e.is_busy(), "задача не завершилась вовремя")


# ---------- тесты: разбор ссылок ----------

@case("Ссылки: VLESS Reality / xHTTP / WS / gRPC, VMess, Trojan, Shadowsocks, SOCKS")
def t_links():
    samples = {
        "vless://u@1.2.3.4:443?security=reality&pbk=K&sni=x&fp=chrome&type=tcp&flow=xtls-rprx-vision#a": "reality",
        "vless://u@[2001:db8::1]:8443?type=xhttp&security=tls&sni=e.com&path=%2Fx&mode=packet-up#b": "tls",
        "vless://u@w.example:443?type=ws&security=tls&host=cdn.example&path=%2Fws#c": "tls",
        "vless://u@g.example:443?type=grpc&security=reality&pbk=K&sni=a&serviceName=s#d": "reality",
        "trojan://p%40ss@t.example:443?sni=t.example#e": "tls",
    }
    for link, sec in samples.items():
        s = links.parse_link(link)
        check(s and s.supported, f"не разобралась ссылка {link[:30]}")
        check(s.outbound["streamSettings"]["security"] == sec, f"неверное шифрование у {link[:30]}")
    vm = base64.b64encode(json.dumps({"add": "v.example", "port": 443, "id": "x", "net": "ws", "tls": "tls",
                                      "path": "/p", "ps": "VM"}).encode()).decode()
    s = links.parse_link("vmess://" + vm)
    check(s.supported and s.name == "VM" and s.outbound["streamSettings"]["network"] == "ws", "VMess")
    s = links.parse_link("ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:pw").decode().rstrip("=") + "@1.1.1.1:8388#ss")
    check(s.supported and s.outbound["settings"]["servers"][0]["method"] == "aes-256-gcm", "Shadowsocks")
    s = links.parse_link("socks5://u:p@10.0.0.1:1080#sk")
    check(s.supported and s.outbound["settings"]["servers"][0]["users"][0]["user"] == "u", "SOCKS")


@case("Ссылки: заглушки провайдера, серверы без шифрования, неподдерживаемые")
def t_links_flags():
    s = links.parse_link(STUB)
    check(s.stub and not s.supported, "заглушка «Включите HWID» не распознана")
    s = links.parse_link("vless://u@0.0.0.0:1?security=none#Подписка истекла")
    check(s.stub, "заглушка с адресом 0.0.0.0 не распознана")
    s = links.parse_link("vless://u@plain.example:8080?security=none&type=ws#Обычный")
    check(s.insecure and s.supported, "сервер без шифрования не помечен")
    s = links.parse_link("vless://u@10.0.0.5:8080?security=none#LAN")
    check(not s.insecure, "сервер в локальной сети ошибочно помечен как небезопасный")
    for bad in ("hysteria://x@h:443#h", "https://t.me/proxy?server=1&port=2&secret=3", "happ://crypt3/abc",
                "vless://u@h.com:443?security=reality#nokey"):
        s = links.parse_link(bad)
        check(s is not None and not s.supported, f"неподдерживаемая ссылка принята: {bad[:25]}")


# ---------- тесты: подписки ----------

@case("Проверка серверов: не больше 2 подключений сразу к одному адресу и SNI, мёртвый адрес — коротко")
def t_host_limiter():
    import threading as th
    mk = lambda i, host, sni: links.parse_link(
        f"vless://11111111-1111-1111-1111-11111111111{i % 10}@{host}:{443 + i}?security=reality&pbk=K&sni={sni}"
        f"&type=tcp#S{i}")
    same = [mk(i, "one.example", "a.com") for i in range(8)]
    other = [mk(i, "two.example", "b.com") for i in range(4)]
    check(tester.conn_key(same[0]) == tester.conn_key(same[5]), "разные порты одного сервера — один адрес/SNI")
    check(tester.conn_key(same[0]) != tester.conn_key(other[0]), "разные серверы — разные ключи")
    lim = tester.HostLimiter(same + other)
    now: dict = {}
    peak: dict = {}
    lock = th.Lock()

    def work(srv):
        k = tester.conn_key(srv)
        with lock:
            now[k] = now.get(k, 0) + 1
            peak[k] = max(peak.get(k, 0), now[k])
        time.sleep(0.05)
        with lock:
            now[k] -= 1
    ts = [th.Thread(target=lim.run, args=(srv, work, srv)) for srv in same + other]
    t0 = time.time()
    [t.start() for t in ts]
    [t.join() for t in ts]
    check(peak[tester.conn_key(same[0])] <= tester.PER_HOST, f"к одному SNI сразу {peak}")
    check(peak[tester.conn_key(other[0])] == tester.PER_HOST, "разные серверы проверяются параллельно")
    check(time.time() - t0 < 1.0, "ограничитель не должен проверять всё по одному")
    lim2 = tester.HostLimiter(same)
    check(not lim2.looks_dead(same[3]), "сначала адрес не считается мёртвым")
    for _ in range(tester.PER_HOST):
        lim2.note(same[0], False)
    check(lim2.looks_dead(same[3]), "после PER_HOST неудач подряд — короткая попытка")
    lim2.note(same[1], True)
    check(not lim2.looks_dead(same[3]), "хоть один ответ — проверяем как обычно")


@case("Подписка: обычная, ссылки-приглашения, трафик и срок")
def t_sub_basic():
    base = f"http://127.0.0.1:{WEB}/sub"
    for raw in (base, "happ://add/" + base, "v2rayng://install-sub?url=" + base.replace(":", "%3A").replace("/", "%2F")):
        sub = subscription.fetch(raw, "v2rayN/7.13.8", timeout=5, hwid="a" * 32)
        check(len(sub.servers) == 4, f"ожидалось 4 сервера, пришло {len(sub.servers)} для {raw[:20]}")
    check(sub.total and sub.expire and sub.title == "Мой VPN", "не прочитаны трафик/срок/название")


@case("Подписка: HWID, лимит устройств, веб-страница, ошибки")
def t_sub_edge():
    sub = subscription.fetch(f"http://127.0.0.1:{WEB}/hwid", "v2rayN/7.13.8", timeout=5, hwid="b" * 32)
    check(len([s for s in sub.servers if s.supported]) == 2, "с HWID должны прийти настоящие серверы")
    sub = subscription.fetch(f"http://127.0.0.1:{WEB}/hwid", "v2rayN/7.13.8", timeout=5, hwid="")
    check(sub.notices, "без HWID должна прийти заглушка")
    sub = subscription.fetch(f"http://127.0.0.1:{WEB}/limit", "v2rayN/7.13.8", timeout=5, hwid="c" * 32)
    check(any("лимит устройств" in w for w in sub.warnings), "нет предупреждения о лимите устройств")
    for path, word in (("/html", "веб-страница"), ("/403", "403")):
        try:
            subscription.fetch(f"http://127.0.0.1:{WEB}{path}", "v2rayN/7.13.8", timeout=5)
            raise AssertionError(f"{path}: ожидалась ошибка")
        except subscription.SubscriptionError as exc:
            check(word in str(exc), f"{path}: в ошибке нет пояснения «{word}»")
    for raw in ("happ://crypt2/zzz", "vless://u@a:1#x", "просто текст"):
        try:
            subscription.normalize_url(raw)
            raise AssertionError(f"«{raw}» должна быть отклонена")
        except subscription.SubscriptionError:
            pass


@case("Подписка заблокирована у провайдера: защищённый DNS, другие серверы, понятная подсказка")
def t_sub_blocked():
    # «через VPN» — всегда через наш прокси, даже для адресов из «исключений» системного прокси Windows
    # (127.*, <local>) и переменной no_proxy: иначе запрос тихо уходит напрямую
    opener = netutil.make_opener(12345)
    req = urllib.request.Request("http://127.0.0.1/x")
    for h in opener.handlers:
        if isinstance(h, urllib.request.ProxyHandler):
            h.proxy_open(req, "http://127.0.0.1:12345", "http")
    check(req.has_proxy() and req.host == "127.0.0.1:12345", "запрос к 127.0.0.1 идёт через наш прокси")
    saved_env = {k: os.environ.get(k) for k in ("no_proxy", "NO_PROXY")}
    os.environ["no_proxy"] = os.environ["NO_PROXY"] = "*"
    try:
        dead = FakeProxy(netutil.find_free_ports(1, 36800)[0])
        BEHAVIOR[dead.port] = "dead"
        try:
            netutil.http_get(f"http://127.0.0.1:{WEB}/sub", proxy_port=dead.port, timeout=3)
            check(False, "no_proxy=* не должен уводить запрос мимо нашего прокси")
        except OSError:
            pass
        finally:
            dead.stop()
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    netutil._DOH_CACHE.clear()
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        check(netutil.is_dns_error(urllib.error.URLError(socket.gaierror(-2, "x"))) and
              not netutil.is_dns_error(ConnectionResetError()), "распознавание ошибки DNS")
        check(netutil.doh_resolve("pinned.invalid") == ["127.0.0.1"] and netutil.doh_resolve("gone.invalid") == [],
              "защищённый DNS")
        # DNS провайдера не знает адрес, защищённый — знает: идём напрямую по адресу, сертификат/имя — настоящие
        sub = subscription.fetch(f"http://pinned.invalid:{WEB}/sub", "v2rayN/7.13.8", timeout=5)
        check(sub.route == subscription.ROUTE_DOH and len(sub.servers) == 4, f"по адресу из защищённого DNS: {sub.route}")
        # адрес есть, но по нему не пускают, а VPN сбрасывает соединение — подсказка про блокировку
        dead = FakeProxy(netutil.find_free_ports(1, 36500)[0])
        BEHAVIOR[dead.port] = "dead"
        closed = netutil.find_free_ports(1, 36600)[0]
        try:
            subscription.fetch(f"http://pinned.invalid:{closed}/sub", "v2rayN/7.13.8", proxy_port=dead.port, timeout=3)
            check(False, "должна быть ошибка")
        except subscription.SubscriptionError as exc:
            msg = str(exc)
            check("напрямую: адрес не найден (DNS)" in msg and subscription.ROUTE_DOH in msg and "через VPN:" in msg
                  and subscription.BLOCKED_HINT in msg, f"понятная ошибка:\n{msg}")
            prev = i18n.lang()
            i18n.set_lang("en")
            try:
                en = i18n.tr(msg)
            finally:
                i18n.set_lang(prev)
            check("Looks like your internet provider blocks" in en and "direct via secure DNS" in en,
                  f"перевод:\n{en}")
        finally:
            dead.stop()
        # напрямую — страница блокировки провайдера интернета: это не ответ подписки, пробуем через VPN
        vpn = FakeProxy(netutil.find_free_ports(1, 36700)[0])
        BEHAVIOR[vpn.port] = "fast"
        try:
            sub = subscription.fetch(f"http://127.0.0.1:{WEB}/rkn", "v2rayN/7.13.8", proxy_port=vpn.port, timeout=5)
            check(sub.route == "через VPN" and len(sub.servers) == 4, f"заглушка провайдера не останавливает: {sub.route}")
            try:
                subscription.fetch(f"http://127.0.0.1:{WEB}/rkn", "v2rayN/7.13.8", timeout=5)
                check(False, "без VPN — ошибка")
            except subscription.SubscriptionError as exc:
                check("страницу блокировки" in str(exc) and subscription.BLOCKED_HINT in str(exc), str(exc))
        finally:
            vpn.stop()
        # нигде не пускает: подписка скачивается через другой рабочий сервер (временное ядро), текущий не трогаем
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.add_servers("vless://33333333-3333-3333-3333-333333333333@ru.example:443?security=reality&pbk=K&sni=a.com"
                      "&type=tcp#%F0%9F%87%B7%F0%9F%87%BA%20Moscow")
        e.test_all()
        fast = next(x for x in e.servers if x.endpoint.startswith("fast"))
        e.connect(fast)
        relay = e._relay_servers()
        check(relay and relay[0].name.endswith("Moscow") and all(x.key != fast.key for x in relay),
              f"сначала российский сервер, без текущего: {[x.name for x in relay]}")
        BEHAVIOR[e.ports["health"]] = "dead"  # «через VPN: соединение сброшено»
        meta = {"id": "blk", "name": "Blocked", "url": f"http://gone.invalid:{WEB}/sub", "title": "", "usage": {},
                "last_update": 0}
        old_wipe, xray.WIPE_CONFIGS = xray.WIPE_CONFIGS, True  # как в программе: настройки с ключами стираются
        try:
            got = e._fetch_into(meta)
        finally:
            xray.WIPE_CONFIGS = old_wipe
        check(got.route.startswith("через сервер «") and "Moscow" in got.route and len(got.servers) == 4,
              f"подписка через другой сервер: {got.route}")
        check(not os.path.exists(os.path.join(e.paths.data_dir, "relay.json")), "настройки временного ядра стёрты")
        check(e.connected and e.current.key == fast.key, "подключение не тронуто")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Свои загрузки в обход блокировок: запасные адреса списков, лимит GitHub, другие серверы")
def t_fetch_any():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old = (dict(xray.GEO_FILES), list(xray.GEO_MIRRORS), xray.XRAY_API_LATEST, xray.XRAY_PAGE_LATEST)
    try:
        # номер новой версии ядра, когда API GitHub не отвечает (лимит запросов)
        xray.XRAY_API_LATEST = f"http://127.0.0.1:{WEB}/xray-api"
        xray.XRAY_PAGE_LATEST = f"http://127.0.0.1:{WEB}/xray-page"
        check(xray.latest_xray_version() == "26.12.1", "версия ядра — по адресу страницы выпуска")
        e = make_engine(tmp)
        e.startup()
        wait_idle(e)  # автообновление списков после запуска — до наших проверок
        # основной адрес списков не открывается, запасной — да
        for name in xray.GEO_FILES:
            xray.GEO_FILES[name] = f"http://127.0.0.1:{WEB}/geo/main/{name}"
        xray.GEO_MIRRORS[:] = [f"http://127.0.0.1:{WEB}/geo/broken-", f"http://127.0.0.1:{WEB}/geo/mirror/"]
        e.update_geo()
        check(os.path.getsize(os.path.join(e.paths.bin_dir, "geoip.dat")) == 20000, "списки скачались с запасного адреса")
        # адрес не находится ни в DNS провайдера, ни в защищённом, VPN выключен — через другой рабочий сервер
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        for name in xray.GEO_FILES:
            xray.GEO_FILES[name] = f"http://geo.invalid:{WEB}/geo/main/{name}"
        xray.GEO_MIRRORS[:] = []
        os.remove(os.path.join(e.paths.bin_dir, "geoip.dat"))
        e.update_geo()
        check(os.path.isfile(os.path.join(e.paths.bin_dir, "geoip.dat")), "списки скачались через другой сервер")
        check(any("скачано через другой сервер" in m for m in MESSAGES), "в журнале видно, как скачано")
        # и нигде не вышло — понятная ошибка, временное ядро не запускается на каждый файл подряд
        BEHAVIOR_SAVE = dict(BEHAVIOR)
        for p in list(BEHAVIOR):
            BEHAVIOR[p] = "dead"
        DEAD.update({"fast.example", "slow.example"})
        try:
            e._relay_failed_at = 0
            try:
                e.update_geo()
                check(False, "должна быть ошибка")
            except Exception as exc:
                check(netutil.is_dns_error(exc) or "адрес" in netutil.human_error(exc), f"ошибка: {exc}")
            check(e._relay_failed_at > 0, "неудача запомнена")
        finally:
            DEAD.difference_update({"fast.example", "slow.example"})
            BEHAVIOR.update(BEHAVIOR_SAVE)
    finally:
        xray.GEO_FILES.clear()
        xray.GEO_FILES.update(old[0])
        xray.GEO_MIRRORS[:] = old[1]
        xray.XRAY_API_LATEST, xray.XRAY_PAGE_LATEST = old[2], old[3]
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Имя сервера заблокировано в DNS провайдера: адрес из защищённого DNS, имя остаётся в TLS и Host")
def t_server_dns():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    DOH_ANSWERS["dnsblocked.example"] = "45.12.0.20"
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_servers("vless://44444444-4444-4444-4444-444444444444@dnsblocked.example:443?security=tls&type=ws"
                      "&path=%2Fw#DNS blocked")
        srv = next(x for x in e.servers if x.address == "dnsblocked.example")
        key = srv.key
        e.test_all([srv])
        check(srv.pinned_ip == "45.12.0.20" and (srv.result or {}).get("ok"), f"сервер работает по адресу: {srv.result}")
        check(srv.key == key, "ключ сервера не меняется")
        ob = xray.proxy_outbounds(srv, "proxy")[0]
        ss = ob["streamSettings"]
        check(ob["settings"]["vnext"][0]["address"] == "45.12.0.20" and ss["tlsSettings"]["serverName"] == "dnsblocked.example"
              and ss["wsSettings"]["host"] == "dnsblocked.example", f"имя осталось в TLS и Host: {ob}")
        check(any("DNS провайдера не знает адрес серверов: 1" in m for m in MESSAGES), "в журнале видно")
        e.connect(srv)
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        proxy = next(o for o in cfg["outbounds"] if o["tag"] == "proxy")
        check(proxy["settings"]["vnext"][0]["address"] == "45.12.0.20", "и в рабочем подключении")
        e.disconnect()
        check(next(x for x in e.servers if x.address == "dnsblocked.example").pinned_ip == "45.12.0.20", "адрес запомнен")
        fast = links.parse_link(SUB_LINKS[0])
        e._pin_server_dns([fast])
        check(fast.pinned_ip == "", "имя, которое не знает никто, не трогаем")
    finally:
        DOH_ANSWERS.pop("dnsblocked.example", None)
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- тесты: маршруты и конфиги ----------

@case("Маршруты: записи, порядок правил, российские сайты, сброс")
def t_routing():
    check(routing.normalize_entry("https://www.YouTube.com/x") == ("domain", "domain:youtube.com"), "URL → домен")
    check(routing.normalize_entry("1.2.3.0/24") == ("ip", "1.2.3.0/24"), "подсеть")
    check(routing.normalize_entry("домен.рф")[1].startswith("domain:xn--"), "кириллический домен")
    rules = routing.build_rules("smart", "x.com", "", "ads.com", ru_direct=True, use_geo=True)
    tags = [_ot(r) for r in rules]
    check(tags[0] == "direct" and "block" in tags, "частные сети и блокировка должны идти первыми")
    check(tags.index("block") < tags.index("proxy"), "свои правила должны проверяться раньше встроенных")
    check(any("domain:ru" in r.get("domain", []) and _ot(r) == "direct" for r in rules), "нет правила .ru → напрямую")
    s = {"proxy_list": "example.com\nyoutube.com", "direct_list": "", "block_list": ""}
    check(routing.user_rule("www.example.com", s) == "proxy", "не найдено своё правило")
    text, removed = routing.remove_host(s["proxy_list"], "www.example.com")
    check(removed == ["example.com"] and "youtube.com" in text, "сброс правила для сайта")
    # QUIC в режиме TUN: российский — напрямую, остальной закрыт (браузер и YouTube сразу идут по TCP через VPN)
    rules = routing.build_rules("vpn", "", "", "", ru_direct=True, use_geo=True, block_quic=True)
    quic = [r for r in rules if r.get("network") == "udp" and r.get("port") == "443"]
    check(len(quic) == 2 and _ot(quic[0]) == "direct" and "domain:ru" in quic[0]["domain"] and _ot(quic[1]) == "block",
          f"QUIC: российский напрямую, остальной закрыт: {quic}")
    check("domain:local" in rules[0].get("domain", []) and _ot(rules[0]) == "direct", "домашняя сеть по имени — напрямую")
    check(rules.index(quic[1]) < next(i for i, r in enumerate(rules) if r.get("network") != "udp" and _ot(r) == "direct"
                                      and "domain:ru" in r.get("domain", [])), "запрет QUIC — раньше остальных правил")
    check(not any(r.get("port") == "443" for r in routing.build_rules("vpn", "", "", "", block_quic=False)),
          "запрет QUIC выключается")
    check(routing.domain_strategy("vpn") == "AsIs" and routing.domain_strategy("smart") == "IPIfNonMatch",
          "всё через VPN — адреса сайтов не спрашиваются у провайдера")


@case("Конфиги Xray: проверочный и рабочий, теги и порты")
def t_configs():
    servers = [links.parse_link(x) for x in SUB_LINKS[:2]]
    cfg = xray.build_test_config(servers, [41001, 41002])
    tags = [o["tag"] for o in cfg["outbounds"]]
    check(len(tags) == len(set(tags)), "повторяющиеся теги в проверочном конфиге")
    run = xray.build_run_config(servers[0], {"mode": "smart", "proxy_list": "", "direct_list": "", "block_list": ""},
                                {"socks": 41010, "http": 41011, "health": 41012, "api": 41013}, "access.log", True)
    check(run["outbounds"][0]["tag"] == "direct", "в умном режиме по умолчанию должно быть «напрямую»")
    check("HandlerService" in run["api"]["services"], "нет HandlerService для переключения на лету")
    known = {o["tag"] for o in run["outbounds"]}
    for r in run["routing"]["rules"]:
        check(_ot(r) in known, f"правило ссылается на несуществующий тег {r['outboundTag']}")
    run2 = xray.build_run_config(servers[0], {"mode": "vpn"}, {"socks": 1, "http": 2, "health": 3, "api": 4}, "a", False)
    check(run2["outbounds"][0]["tag"] == "proxy", "в режиме «всё через VPN» по умолчанию должен быть VPN")
    check(run2["routing"]["domainStrategy"] == "AsIs" and run["routing"]["domainStrategy"] == "IPIfNonMatch",
          "стратегия адресов по режиму")
    check(not any(r.get("port") == "443" for r in run2["routing"]["rules"]), "без TUN QUIC не трогается")
    run3 = xray.build_run_config(servers[0], {"mode": "vpn"}, {"socks": 1, "http": 2, "health": 3, "api": 4}, "a", False,
                                 tun={"engine": "xray"})
    check(any(r.get("port") == "443" and _ot(r) == "block" for r in run3["routing"]["rules"]), "в TUN QUIC закрыт")
    from pult import settings as setmod
    check(setmod.DEFAULTS["mode"] == "vpn" and setmod.DEFAULTS["block_quic"], "по умолчанию всё через VPN")


@case("Всё через VPN: сайт не открывается через сервер — другой сервер; ни через один — вопрос «напрямую?»")
def t_auto_vpn():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_check, old_api, old_stall = services.check_url, xray.api_command, services.stall_test
    probes = []
    try:
        e = make_engine(tmp)
        e.startup()
        check(e.settings["mode"] == "vpn", "по умолчанию всё через VPN")
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        e.connect(e.best())
        check(e.connected, "подключено")
        health, http_port = e.ports["health"], e.ports["http"]
        tries: dict = {}

        def where(port):
            return "direct" if port in (None, e._direct_http()) else "vpn" if port == health else \
                "current" if port == http_port else "other"

        def fake_check(url, port, region_sensitive, timeout=10.0):
            host, how = url.split("/")[2], where(port)
            probes.append((host, how))
            fail = {"state": services.BLOCKED, "detail": "соединение сброшено", "ms": None}
            ok = {"state": services.OK, "detail": "код 200", "ms": 5}
            if how == "direct":
                return ok
            if host.endswith("flaky.example") and how == "vpn":
                tries[host] = tries.get(host, 0) + 1
                return fail if tries[host] == 1 else ok
            if host.endswith(("nlsite.example", "nocdn.example", "manual.example", "direct.example")):
                return fail  # не открывается ни через один сервер
            if host.endswith(("srv.example", "check.example")) and how in ("vpn", "current"):
                return fail  # через этот сервер нет, через другой — да
            if how == "current" and host.endswith("direct.example"):
                return fail
            return ok
        services.check_url = fake_check
        xray.api_command = lambda paths, port, args, exe=None: True

        def wait_queue():
            deadline = time.time() + 20
            while time.time() < deadline and (e._auto_q or e._auto_queued):
                time.sleep(0.05)

        e._auto_offer("www.srv.example", "proxy", 443)
        e._auto_offer("flaky.example", "proxy", 443)
        e._auto_offer("nlsite.example", "proxy", 443)
        e._auto_offer("img.nocdn.example", "proxy", 443)  # не сам сайт, а его картинки — не спрашиваем
        wait_queue()
        auto = e.settings["auto_sites"]
        check(auto.get("srv.example", {}).get("via") == "server", f"через этот сервер нет — через другой: {auto}")
        check("flaky.example" not in auto and "flaky.example" in e.settings["auto_seen"],
              "разовый сбой соединения — правило не нужно")
        asked = [d["item"]["site"] for ev, d in e.events if ev == "vpn_site"]
        check(asked == ["nlsite.example"], f"спросили только про сам сайт: {asked}")
        check([x["site"] for x in e.state()["vpn_suspects"]] == ["nlsite.example"], "вопрос виден в окне программы")
        check(not any(how == "direct" for h, how in probes), "сайты через VPN напрямую не проверялись")
        check("nlsite.example" not in (e.settings.get("direct_list") or ""), "без ответа напрямую не пускает")
        # VPN сам подводит — сайт не виноват, ничего не решаем
        e._health_check = lambda: None  # монитор не должен «починить» счётчик посреди проверки
        deadline = time.time() + 20  # отложенное переподключение после автоправил тоже сбрасывает счётчик — дождёмся его
        while (getattr(e, "_auto_reconnect_pending", False) or e.conn_busy()) and time.time() < deadline:
            time.sleep(0.1)
        e.connect = lambda *a, **k: None  # и никаких переподключений, пока VPN «подводит»
        e._ping_failures = 2
        # подмена — до того, как сайт попадёт в очередь: иначе фоновая проверка может успеть спросить старую подмену
        services.check_url = lambda url, port, region_sensitive, timeout=10.0: {"state": services.BLOCKED, "detail": "x", "ms": None}
        e._auto_offer("down.example.org", "proxy", 443)
        wait_queue()
        check("example.org" not in e.settings["auto_sites"] and "example.org" not in e.settings["auto_seen"],
              "VPN не отвечает — сайт не помечается и не уходит на другой сервер")
        e._ping_failures = 0
        del e._health_check, e.connect
        services.check_url = fake_check
        # ответ «Напрямую»
        e.vpn_site_answer("nlsite.example", True)
        check(e._site_choice("nlsite.example") == "direct",
              "ответ «Напрямую» — своё правило")
        check(not e.state()["vpn_suspects"], "вопрос убран")
        e._vpn_site_ask("manual.example", "x")
        e.vpn_site_answer("manual.example", False)
        check(e.settings["auto_seen"]["manual.example"].get("ignore") and e._site_choice("manual.example") == "auto",
              "ответ «Оставить через VPN» — больше не спрашивает")
        e._vpn_site_asked.clear()
        e.settings["auto_ask_direct"] = False
        n = len([1 for ev, _ in e.events if ev == "vpn_site"])
        e._vpn_site_ask("other.example", "x")
        check(len([1 for ev, _ in e.events if ev == "vpn_site"]) == n, "вопрос выключается")
        # «Проверить сайт»: через этот сервер нет — другой сервер; ни через один — напрямую (человек сам попросил)
        r = e.check_site("check.example")
        check(r["action"] == "server" and r["route"].startswith("server:") and r["results"].get("other"),
              f"проверка сайта: другой сервер: {r['verdict']}")
        r = e.check_site("https://direct.example/page")
        check(r["action"] == "direct" and r["route"] == "direct", f"проверка сайта: напрямую: {r['verdict']}")
        r = e.check_site("fine.example.net")
        check(r["action"] == "" and r["route"] == "auto" and "выбери ниже" in r["verdict"],
              f"сайт отвечает — можно выбрать путь вручную: {r['verdict']}")
        # «Работает не полностью»: ни через один сервер не качается, напрямую — да
        def fake_stall(host, proxy_port=None, **kw):
            if where(proxy_port) == "direct" or not host.endswith("repair.example"):
                return {"state": services.STALL_OK, "bytes": 70000, "detail": "68 КБ", "ms": 300}
            return {"state": services.STALL_FAIL, "bytes": 0, "detail": "соединение сброшено", "ms": None}
        services.stall_test = fake_stall
        rr = e.repair_site("repair.example")
        check(rr["fixed"] == 1 and any(x.get("fix") == "direct" for x in rr["hosts"])
              and routing.user_rule("repair.example", e.settings) == "direct", f"починка: напрямую: {rr}")
        e.disconnect()
    finally:
        services.check_url, xray.api_command, services.stall_test = old_check, old_api, old_stall
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def _fake_socks_udp() -> tuple[int, callable]:
    """Мини-SOCKS5 с UDP ASSOCIATE: на запрос DNS отвечает одним адресом A (для проверки socks_udp_dns)."""
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(4)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    alive = [True]

    def serve_tcp():
        while alive[0]:
            try:
                c, _ = tcp.accept()
            except OSError:
                return
            try:
                c.recv(3)
                c.sendall(b"\x05\x00")
                c.recv(10)
                c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + udp.getsockname()[1].to_bytes(2, "big"))
                time.sleep(3)
            except OSError:
                pass
            finally:
                c.close()

    def serve_udp():
        while alive[0]:
            try:
                data, addr = udp.recvfrom(4096)
            except OSError:
                return
            hdr, query = data[:10], data[10:]
            if data[3] != 1:
                continue
            answer = bytearray(query[:2]) + b"\x81\x80" + query[4:6] + b"\x00\x01\x00\x00\x00\x00" + query[12:]
            answer += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton("142.250.1.1")
            udp.sendto(hdr + bytes(answer), addr)

    threading.Thread(target=serve_tcp, daemon=True).start()
    threading.Thread(target=serve_udp, daemon=True).start()

    def close():
        alive[0] = False
        tcp.close()
        udp.close()
    return tcp.getsockname()[1], close


@case("Полная проверка: сеть провайдера, VPN в бою, отпечатки TLS, UDP, отчёт без секретов")
def t_fullcheck():
    from pult import fullcheck
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    from pult import certcheck
    saved = (services.check_url, services.stall_test, netutil.speed_test, netutil.doh_resolve, fullcheck._system_ips,
             fullcheck.udp_dns, fullcheck.socks_udp_dns, fullcheck._data_flow, fullcheck.battle_config)
    saved_fetch, saved_roots = certcheck.fetch, certcheck.russian_roots
    certcheck.fetch = lambda host, proxy_port=None, timeout=8.0: {"state": "ok", "issuer": "Google Trust Services",
                                                                    "russian": [], "interceptor": "", "sha256": "", "error": ""}
    certcheck.russian_roots = lambda certs=None: []
    close_socks = None
    try:
        # SOCKS5 UDP: настоящий разбор ответа ядра
        port, close_socks = _fake_socks_udp()
        check(fullcheck.socks_udp_dns(port, timeout=3), "UDP через SOCKS5: запрос DNS дошёл и ответ разобран")
        close_socks()
        close_socks = None
        check(not fullcheck.socks_udp_dns(netutil.find_free_ports(1, 47000)[0], timeout=1), "нет ядра — UDP не работает")

        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        lines = []
        c = fullcheck.Collector(lines.append)

        # блокировки в сети: DNS-заглушка, UDP закрыт, белые списки
        fullcheck._system_ips = lambda host: ["127.0.0.1"] if host == "rutracker.org" else []
        netutil.doh_resolve = lambda host, timeout=6.0: ["104.16.0.1"]
        fullcheck.udp_dns = lambda server, timeout=3.0: False
        blocked = {"state": services.BLOCKED, "detail": "соединение сброшено", "ms": None}
        fine = {"state": services.OK, "detail": "код 200", "ms": 30}
        services.check_url = lambda url, port, region_sensitive=False, timeout=10.0: fine if "ya.ru" in url else blocked
        fullcheck.stage_network(c)
        got = {(i["level"], i["title"].split(":")[0]) for i in c.items}
        check(("info", "DNS провайдера прячет заблокированные сайты") in got, f"подмена DNS замечена: {got}")
        check(any(i["level"] == "warn" and "UDP за границу не проходит" in i["title"] for i in c.items), "UDP закрыт")
        check(any(i["level"] == "error" and "белые списки" in i["title"] for i in c.items), "белые списки замечены")
        c.items.clear()
        services.check_url = lambda url, port, region_sensitive=False, timeout=10.0: fine
        fullcheck.udp_dns = lambda server, timeout=3.0: True
        fullcheck.stage_network(c)
        check(any(i["level"] == "ok" and "Белых списков нет" in i["title"] for i in c.items)
              and any(i["level"] == "ok" and "UDP за границу проходит" in i["title"] for i in c.items), "обычная сеть")

        # VPN в бою: лучший сервер — данные идут, второй — замирают; потом лучший — «подключено, но пусто»
        c.items.clear()
        ok_flow = {"state": services.STALL_OK, "bytes": 70000, "detail": "", "ms": 400}
        flows = iter([ok_flow, {"state": services.STALL_STALL, "bytes": 16000, "detail": "замирает", "ms": 4000},
                      {"state": services.STALL_FAIL, "bytes": 0, "detail": "сайт не отвечает", "ms": None}])
        fullcheck._data_flow = lambda port: next(flows, ok_flow)
        netutil.speed_test = lambda port, urls, seconds=8.0, stop_event=None: {"ok": True, "mbps": 42.5, "bytes": 1, "error": ""}
        fullcheck.socks_udp_dns = lambda port, server=("1.1.1.1", 53), timeout=6.0: True
        spy: dict = {}
        orig_cfg = saved[8]

        def capture(servers, ports, fp_ports, udp_port, version):
            cfg = orig_cfg(servers, ports, fp_ports, udp_port, version)
            spy.update(fp=list(fp_ports), cfg=cfg, n=len(servers), udp=udp_port)
            return cfg
        fullcheck.battle_config = capture

        def check_fp(url, port, region_sensitive=False, timeout=10.0):
            return blocked if spy.get("fp") and port == spy["fp"][0] else fine  # отпечаток chrome режут
        services.check_url = check_fp
        fullcheck.stage_battle(c, e)
        cfg = spy["cfg"]
        n = spy["n"]
        check(n == min(fullcheck.TOP_SERVERS, len(tester.ranked(e.servers))) >= 2
              and len(spy["fp"]) == len(fullcheck.FINGERPRINTS), f"лучшие серверы и все отпечатки: {n}")
        fps = [fullcheck._current_fp(cfg, f"out{n + i}") for i in range(len(fullcheck.FINGERPRINTS))]
        check(fps == fullcheck.FINGERPRINTS, f"отпечатки выставлены на копии первого сервера: {fps}")
        check(any(ib["protocol"] == "socks" and ib["settings"].get("udp") for ib in cfg["inbounds"])
              and {"type": "field", "inboundTag": ["udp0"], "outboundTag": "out0"} in cfg["routing"]["rules"],
              "вход SOCKS с UDP ведёт на лучший сервер")
        lv = [i["level"] for i in c.items]
        titles = " | ".join(i["title"] for i in c.items)
        check(lv[:2] == ["ok", "error"] and "замирают" in c.items[1]["title"], f"данные по серверам: {titles}")
        check(any("42.5 Мбит/с" in i["title"] for i in c.items), "скорость")
        check(any(i["level"] == "warn" and "«chrome» из ссылки режут" in i["title"] for i in c.items),
              f"отпечаток из ссылки режут, другие проходят: {titles}")
        check(any(i["level"] == "ok" and "UDP через VPN работает" in i["title"] for i in c.items), "UDP через VPN")
        battle = list(c.items)
        c.items.clear()
        fullcheck.stage_battle(c, e)  # теперь у лучшего сервера пинг есть, а данных нет
        check(c.items[0]["level"] == "error" and "данные не идут" in c.items[0]["title"],
              f"«подключено, но пусто»: {c.items[0]}")
        c.items[:] = battle

        # отчёт: разделы, итоги, нет адресов серверов и ссылки подписки
        c.items.append({"section": "battle", "level": "info", "title": e.servers[0].address,
                        "detail": f"http://127.0.0.1:{WEB}/sub"})
        rep = fullcheck.finish(c, e, 12.0)
        with open(rep["path"], encoding="utf-8") as f:
            text = f.read()
        check(os.path.dirname(rep["path"]) == e.paths.reports_dir and e.paths.reports_dir.endswith("Отчёты"),
              "отчёт в папке «Отчёты» рядом с программой")
        check(e.servers[0].address not in text and "/sub" not in text and e.servers[0].link not in text,
              "в отчёте нет адресов серверов и ссылки подписки")
        check("== VPN в бою ==" in text and any(x.startswith("VPN в бою: ошибок") for x in rep["summary"]),
              f"разделы и итоги: {rep['summary']}")
        c2 = fullcheck.Collector()
        c2.start("battle")
        c2.add("skip", "ядра нет")
        check(fullcheck.finish(c2, e, 1.0)["summary"] == ["VPN в бою: пропущено"], "пропущенный раздел — не «всё хорошо»")

        # функции Windows: итоги field_check одной строкой JSON
        fake_app = os.path.join(tmp, "fake_app")
        os.makedirs(fake_app)
        with open(os.path.join(fake_app, "field_check.py"), "w", encoding="utf-8") as f:
            f.write("import json\nprint('проверяю…')\nprint(json.dumps({'results': [{'section': 'Windows', "
                    "'level': 'warn', 'title': 'Wi-Fi', 'detail': 'нет адаптера'}]}))\n")
        c.items.clear()
        fullcheck.stage_windows(c, fake_app)
        check(c.items and c.items[0]["title"] == "Windows: Wi-Fi" and c.items[0]["level"] == "warn",
              f"итоги field_check разобраны: {c.items}")
    finally:
        (services.check_url, services.stall_test, netutil.speed_test, netutil.doh_resolve, fullcheck._system_ips,
         fullcheck.udp_dns, fullcheck.socks_udp_dns, fullcheck._data_flow, fullcheck.battle_config) = saved
        certcheck.fetch, certcheck.russian_roots = saved_fetch, saved_roots
        if close_socks:
            close_socks()
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Что нового: в CHANGELOG.md описана текущая версия")
def t_changelog():
    from pult import APP_VERSION
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "CHANGELOG.md")
    if not os.path.isfile(path):
        return  # в собранной программе файла может не быть
    with open(path, encoding="utf-8") as f:
        text = f.read()
    m = re.search(rf"^## {re.escape(APP_VERSION)}(?![\d.])[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    check(m and m.group(1).strip(), f"нет раздела «## {APP_VERSION}» в CHANGELOG.md")
    android = os.path.join(root, "android", "app", "build.gradle")
    if os.path.isfile(android):
        with open(android, encoding="utf-8") as f:
            aver = re.search(r"versionName '([^']+)'", f.read())
        check(aver and f"Android {aver.group(1)}" in m.group(0).split("\n", 1)[0],
              f"в заголовке раздела нет версии Android ({aver.group(1) if aver else '?'})")


@case("Журнал ошибок: сбои кода, проблемы, склейка, заявка на GitHub без секретов")
def t_errorlog():
    from pult import errorlog
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_hooks = (sys.excepthook, threading.excepthook)
    try:
        secret = "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443"
        log = errorlog.ErrorLog(tmp, scrub=lambda t: t.replace("203.0.113.7", "<адрес>"), app_dir=tmp)
        log.record("problem", "Сервер 3 не отвечает", "через 203.0.113.7", where="server_down")
        log.record("problem", "Сервер 5 не отвечает", "через 203.0.113.7", where="server_down")
        check(len(log.entries) == 1 and log.entries[0]["count"] == 2, "одинаковые записи склеиваются (цифры не мешают)")
        try:
            {}["нет-ключа"]
        except KeyError as exc:
            log.record_exc(exc, "задача: тест")
        crash = log.entries[-1]
        check(crash["kind"] == "crash" and "KeyError" in crash["title"] and "Traceback" in crash["trace"], "сбой кода с трассировкой")
        with open(log.path, "a", encoding="utf-8") as f:
            f.write("{битая строка\n")
        again = errorlog.ErrorLog(tmp)
        check(len(again.entries) == 2, "журнал читается после перезапуска, битая строка пропускается")
        with open(log.path, encoding="utf-8") as f:
            raw = f.read()
        check("203.0.113.7" not in raw and tmp not in raw, "в файле нет адресов и папки программы")
        text = log.issue_text()
        check(text["title"].startswith("[") and "KeyError" in text["title"] and "```" in text["body"]
              and "Что я делал" in text["body"], "заявка: заголовок, трассировка, место для описания")
        url = log.issue_url("me/vedomyj-vpn")
        check(url.startswith("https://github.com/me/vedomyj-vpn/issues/new?") and "labels=bug" in url, "ссылка на заявку")
        check(errorlog.repo_from_url("https://github.com/me/vedomyj-vpn/releases/latest/download/latest.json") == "me/vedomyj-vpn"
              and errorlog.repo_from_url("") == "", "репозиторий из адреса обновлений")
        for i in range(errorlog.MAX_ENTRIES + 20):
            log.record("check", f"запись {'x' * (i % 7)}{chr(1040 + i % 30)}", where=str(i))
        check(len(errorlog.ErrorLog(tmp).entries) <= errorlog.MAX_ENTRIES, "журнал не растёт бесконечно")
        log.clear()
        threading.excepthook = lambda args: None  # стандартный вывод трассировки в самопроверке не нужен
        errorlog.install_hooks(log)
        th = threading.Thread(target=lambda: [][1], name="тест")
        th.start()
        th.join()
        check(any(x["kind"] == "crash" and "IndexError" in x["title"] for x in log.entries), "падение потока — в журнал")
        sys.excepthook, threading.excepthook = old_hooks

        # движок: проблемы и неожиданные ошибки задач — в журнал; понятные ошибки — только как проблема
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.errors.clear()
        e.problem("test_problem", "Test problem", "address " + e.servers[0].address)
        rec = e.errors.entries[-1]
        check(rec["kind"] == "problem" and e.servers[0].address not in json.dumps(rec, ensure_ascii=False),
              "проблема записана без адреса сервера")

        def boom():
            return {}["x"]

        def polite():
            raise RuntimeError("Clear error for a human")
        e.run_task("Crash test", boom)
        wait_idle(e)
        e.run_task("Polite test", polite)
        wait_idle(e)
        kinds = [(x["kind"], x["where"]) for x in e.errors.entries]
        check(("crash", "задача: Crash test") in kinds, f"неожиданная ошибка задачи — сбой кода: {kinds}")
        check(("crash", "задача: Polite test") not in kinds, "понятная ошибка — не сбой кода")
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        st = ui.dispatch("errors_list", {})
        check(st["items"] and st["items"][0]["kind"] in ("crash", "problem") and "file" in st, "журнал в окне")
        check(ui.dispatch("errors_repo", {"repo": "me/vedomyj-vpn"}) == "me/vedomyj-vpn"
              and e.errors_state()["repo"] == "me/vedomyj-vpn", "свой репозиторий сохраняется")
        res = ui.dispatch("errors_issue", {})
        check(res["url"].startswith("https://github.com/me/vedomyj-vpn/issues/new"), "заявка на GitHub из окна")
        try:
            ui.dispatch("errors_repo", {"repo": "not a repo"})
            check(False, "мусор вместо репозитория не принимается")
        except RuntimeError:
            pass
        ui.dispatch("errors_clear", {})
        check(not e.errors.entries and e.state()["errors_count"] == 0, "журнал очищается")
    finally:
        sys.excepthook, threading.excepthook = old_hooks
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


# сертификат «Минцифры» только для проверки (самоподписанный, localhost, 2026–2046) — хранится без PEM-заголовков
TEST_CA_KEY = ("MHcCAQEEIOCyOriDuL/WE/Oty3nNTpOWhivR73atIQXRy3A/beuLoAoGCCqGSM49AwEHoUQDQgAEoVLNTg40kcdnuGVMyHKpNzUvmyw40aX+"
               "DbzUkW2Tzc57GkVKMb1xctVdxqqasaXMwsNAbMXNbfQAcikE/gKhOA==")
TEST_CA_CERT = ("MIICSTCCAe+gAwIBAgIUdhQyq2MT2A/lg3togWRyN8u/ClMwCgYIKoZIzj0EAwIwbzELMAkGA1UEBhMCUlUxPzA9BgNVBAoMNlRoZSBNaW5p"
                "c3RyeSBvZiBEaWdpdGFsIERldmVsb3BtZW50IGFuZCBDb21tdW5pY2F0aW9uczEfMB0GA1UEAwwWUnVzc2lhbiBUcnVzdGVkIFN1YiBDQTAe"
                "Fw0yNjExMTgxOTQxMTJaFw00NjExMTMxOTQxMTJaMG8xCzAJBgNVBAYTAlJVMT8wPQYDVQQKDDZUaGUgTWluaXN0cnkgb2YgRGlnaXRhbCBE"
                "ZXZlbG9wbWVudCBhbmQgQ29tbXVuaWNhdGlvbnMxHzAdBgNVBAMMFlJ1c3NpYW4gVHJ1c3RlZCBTdWIgQ0EwWTATBgcqhkjOPQIBBggqhkjO"
                "PQMBBwNCAAShUs1ODjSRx2e4ZUzIcqk3NS+bLDjRpf4NvNSRbZPNznsaRUoxvXFy1V3GqpqxpczCw0Bsxc1t9AByKQT+AqE4o2kwZzAdBgNV"
                "HQ4EFgQUMkOHN5TPpcyACdRX+1fzXlihT1gwHwYDVR0jBBgwFoAUMkOHN5TPpcyACdRX+1fzXlihT1gwDwYDVR0TAQH/BAUwAwEB/zAUBgNV"
                "HREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwIDSAAwRQIgB76HcdDi8cqUF0Zg8IPZTTeinBHT9UiKXpQmT2xwIhQCIQCxhzukar1MEl8O"
                "1+yNcd0v+0W0l6rQLkg9DRw+t9Y7yg==")


def _pem(kind: str, b64: str) -> str:
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "\n".join(["-----BEGIN " + kind + "-----", *lines, "-----END " + kind + "-----", ""])


@case("Сертификаты: сертификат Минцифры в системе, подмена напрямую и через VPN, антивирус, значок «!»")
def t_certcheck():
    from pult import certcheck
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    saved = (certcheck._connect, certcheck.verify_context, certcheck.check)
    srv = None
    try:
        der = base64.b64decode(TEST_CA_CERT)
        check(certcheck.russian_names(der)[:1] == ["Russian Trusted Sub CA"] and certcheck.russian_roots([der, b"x"])
              and not certcheck.russian_roots([b"GlobalSign Root"]), "сертификат Минцифры узнаётся по содержимому")
        # настоящий TLS: локальный сервер с «сертификатом Минцифры»
        cert_path, key_path = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
        with open(cert_path, "w") as f:
            f.write(_pem("CERTIFICATE", TEST_CA_CERT))
        with open(key_path, "w") as f:
            f.write(_pem("EC PRIVATE KEY", TEST_CA_KEY))
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(cert_path, key_path)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]

        def serve():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                try:
                    with sctx.wrap_socket(c, server_side=True) as t:
                        t.recv(10)
                except (OSError, ssl.SSLError):
                    pass
        threading.Thread(target=serve, daemon=True).start()
        certcheck._connect = lambda host, proxy_port, timeout: socket.create_connection(("127.0.0.1", port), timeout=timeout)
        bad = certcheck.fetch("localhost")
        check(bad["state"] == "bad" and "Russian Trusted Sub CA" in bad["russian"], f"чужой сертификат пойман: {bad}")
        trusting = ssl.create_default_context(cafile=cert_path)
        certcheck.verify_context = lambda: trusting  # как будто сертификат Минцифры стоит в системе
        ok = certcheck.fetch("localhost")
        check(ok["state"] == "ok" and ok["russian"] and "Ministry" in ok["issuer"], f"с сертификатом в системе: {ok}")
        certcheck._connect, certcheck.verify_context = saved[0], saved[1]

        # итог: разные случаи подмены
        def site(issuer="Google Trust Services", state="ok", russian=(), av=""):
            return {"state": state, "issuer": issuer, "russian": list(russian), "interceptor": av, "sha256": "", "error": "x"}
        clean = certcheck.check(10808, hosts=["a.com"], roots=[], fetcher=lambda h, p: site())
        check(not clean["mitm"] and not clean["vpn_mitm"] and clean["errors"] == 0, "чисто — ошибок нет")
        r = certcheck.check(None, hosts=["a.com"], roots=["Russian Trusted Root CA"], fetcher=lambda h, p: site())
        check(r["warnings"] == 1 and not r["mitm"] and "Минцифры" in r["items"][0]["title"], "сертификат в системе — предупреждение")
        r = certcheck.check(10808, hosts=["a.com"], roots=[],
                            fetcher=lambda h, p: site() if p else site("Russian Trusted Sub CA", russian=["Russian Trusted Sub CA"]))
        check(r["mitm"] and not r["vpn_mitm"] and any("подменён" in i["title"] and "через vpn он настоящий" in i["detail"].lower()
                                                     for i in r["items"]), "подмена напрямую, через VPN — настоящий")
        r = certcheck.check(10808, hosts=["a.com"], roots=[], fetcher=lambda h, p: site(state="bad") if p else site())
        check(r["vpn_mitm"] and not r["mitm"], "подменяет сам сервер VPN")
        r = certcheck.check(None, hosts=["a.com"], roots=[], fetcher=lambda h, p: site("Kaspersky Anti-Virus Personal Root", av="Kaspersky"))
        check(not r["mitm"] and any(i["state"] == "info" and "Kaspersky" in i["title"] for i in r["items"]), "антивирус — не подмена")
        r = certcheck.check(None, hosts=["a.com"], roots=[], fetcher=lambda h, p: site("Acme Office Proxy"))
        check(r["mitm"] and r["warnings"] == 1, "неизвестный выпускающий центр — предупреждение")
        r = certcheck.check(None, hosts=["a.com"], roots=[], fetcher=lambda h, p: site(state="fail"))
        check(r["errors"] == 0 and not r["mitm"], "закрытый провайдером сайт — не подмена")

        # движок: значки «!», «Понятно», журнал
        e = make_engine(tmp)
        e.startup()
        certcheck.check = lambda vpn_port=None, hosts=None, roots=None, fetcher=None, direct=True: saved[2](
            vpn_port, hosts=["a.com"], roots=["Russian Trusted Root CA"],
            fetcher=lambda h, p: site("Russian Trusted Sub CA", russian=["Russian Trusted Sub CA"]))
        res = e.cert_check()
        keys = {p["key"]: p["level"] for p in e.problems_list()}
        check(keys.get("cert_mitm") == "error" and "cert_root" in keys and res["mitm"], f"значки «!»: {keys}")
        check(any(x["where"] == "cert_mitm" for x in e.errors.entries), "подмена — в журнал ошибок")
        e.cert_ack()
        check("cert_root" not in {p["key"] for p in e.problems_list()} and e.settings["cert_root_ack"] == ["Russian Trusted Root CA"],
              "«Понятно» убирает значок про сертификат в системе")
        e.cert_check()
        check("cert_root" not in {p["key"] for p in e.problems_list()} and e.state()["certs"]["acked"],
              "после «Понятно» тот же сертификат больше не тревожит")
        certcheck.check = lambda vpn_port=None, hosts=None, roots=None, fetcher=None, direct=True: saved[2](
            vpn_port, hosts=["a.com"], roots=[], fetcher=lambda h, p: site())
        e.cert_check()
        check("cert_mitm" not in {p["key"] for p in e.problems_list()}, "подмена пропала — значок тоже")
    finally:
        certcheck._connect, certcheck.verify_context, certcheck.check = saved
        if srv:
            srv.close()
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Старый «умный» режим → «всё через VPN» один раз; сервер под нагрузкой не меняется зря")
def t_routing_v2():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = e2 = None
    real_ping = netutil.http_ping
    try:
        e = make_engine(tmp)
        e.settings.update(mode="smart", ru_direct=False, routing_v2=False)
        e.startup()
        check(e.settings["mode"] == "vpn" and e.settings["ru_direct"] and e.settings["routing_v2"],
              f"старый умный режим → всё через VPN: {e.settings['mode']}")
        check(any("Маршрутизация: теперь через VPN идёт всё" in x for x in e.logs_view()), "в журнале объяснение")
        e.settings["mode"] = "smart"  # потом сам выбрал экономный — больше не трогаем
        e.save()
        e.shutdown()
        e2 = make_engine(tmp)
        e2.startup()
        check(e2.settings["mode"] == "smart", "выбранный потом экономный режим не сбрасывается")
        e2.settings["mode"] = "vpn"
        e2.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e2.test_all()
        e2.connect(e2.best())
        check(e2.connected, "подключено")
        e2._poll_stats = lambda: None  # скорость задаёт тест
        e2.settings["autopilot"] = False  # иначе на медленной машине автопилот успевает сменить сервер (и снять «упал»)
        e2._tun_broken_check = lambda: False  # 1.39.3: настоящий TUN этого компьютера (работающая программа) — не про этот тест
        dead = {"ok": False, "error": "нет ответа", "ping_ms": None, "delay_ms": None}
        netutil.http_ping = lambda *a, **k: dict(dead)
        e2.live.update(main_down=400 * 1024, proxy_down=400 * 1024, proxy_up=0)
        for _ in range(3):
            e2._health_check()
        check(e2._ping_failures == 0 and not any(p["key"] == "server_down" for p in e2.problems_list()),
              "видео качается через сервер — проверка не пробилась, но сервер жив")
        e2.live.update(main_down=0, proxy_down=0)
        for _ in range(6):  # 1.40.2: на занятом компьютере фоновая проверка могла вклиниться и сбить счёт двух подряд
            e2._health_check()
            if any(p["key"] == "server_down" for p in e2.problems_list()):
                break
        check(any(p["key"] == "server_down" for p in e2.problems_list()), "данных нет и проверка не проходит — сервер упал")
        netutil.http_ping = lambda *a, **k: {"ok": True, "error": "", "ping_ms": 120, "delay_ms": 5000}
        e2.live.update(proxy_down=2 * 1024 * 1024)
        for _ in range(4):
            e2._health_check()
        check(e2._slow_count == 0, "медленно под загрузкой — не повод менять сервер")
        e2.live.update(proxy_down=0)
        for _ in range(3):
            e2._health_check()
        check(e2._slow_count >= 3, "медленно без загрузки — сервер правда медленный")
        e2.disconnect()
    finally:
        netutil.http_ping = real_ping
        for x in (e, e2):
            if x:
                x.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Выгрузка в Happ: ссылка профиля")
def t_happ():
    link = happ.profile_link({"mode": "smart", "proxy_list": "x.com", "direct_list": "", "block_list": ""})
    check(link.startswith("happ://routing/onadd/"), "неверная ссылка")
    prof = json.loads(base64.b64decode(link.split("/onadd/")[1]))
    check(prof["Name"] and "domain:x.com" in prof["ProxySites"] and prof["GlobalProxy"] == "false", "содержимое профиля")


@case("Разбор журнала соединений Xray")
def t_access():
    item = xray.parse_access_line("2026/11/11 22:30:01.1 from 127.0.0.1:5 accepted tcp:www.youtube.com:443 [http-in -> proxy]")
    check(item and item["host"] == "www.youtube.com" and item["outbound"] == "proxy", "строка журнала")
    check(xray.parse_access_line("x accepted tcp:a.com:80 [health-in -> proxy]") is None, "служебные строки должны скрываться")


# ---------- тесты: движок целиком ----------

@case("Движок: подписка → проверка → скорость → подключение → статистика")
def t_engine_flow():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        check(len(e.servers) == 4, "серверы подписки не появились")
        working = e.test_all()
        check(working == 2, f"ожидалось 2 рабочих сервера, получилось {working}")
        e.speed_top(3)
        best = e.best()
        check(best and best.name.endswith("Fast"), "лучшим должен быть быстрый сервер")
        e.connect(best)
        check(e.connected, "не подключилось")
        HEALTH_PORT["port"] = e.ports["health"]
        e._poll_stats()
        time.sleep(0.1)
        e._poll_stats()
        check(e.live["proxy_down"] > 0, "не считается скорость")
        with open(e.paths.access_log, "a") as f:
            f.write("2026/11/11 22:30:01.1 from 127.0.0.1:5 accepted tcp:www.youtube.com:443 [http-in -> proxy]\n")
        e._tail_access_log()
        check("www.youtube.com" in e.connections, "журнал соединений не читается")
        st = e.state()
        json.dumps(st)
        check(st["connected"] and st["current"]["name"].endswith("Fast"), "состояние для интерфейса")
        e.disconnect()
        check(not e.connected, "не отключилось")
        e.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Две очереди: пока идёт долгая задача (zapret, списки), VPN включается, переключается и выключается")
def t_lanes():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        fast = next(s for s in e.servers if s.endpoint.startswith("fast"))
        slow = next(s for s in e.servers if s.endpoint.startswith("slow"))
        done = {"bg": False}

        def long_job():  # как подбор стратегии zapret: долго и с проверкой «Стоп»
            for _ in range(30):
                e.check_stop()
                time.sleep(0.05)
            done["bg"] = True

        check(e.run_task("Подбираю стратегию zapret", long_job), "долгая задача запущена")
        time.sleep(0.05)
        check(e.bg_busy() and not e.conn_busy(), "занята только фоновая очередь")
        check(not e.run_task("Обновляю списки", lambda: None), "вторая долгая задача ждёт")
        check(e.run_task("Подключаюсь", e.connect, fast, lane="conn"), "подключение не ждёт долгую задачу")
        t0 = time.time()
        while (not e.connected or e.conn_busy()) and time.time() - t0 < 5:  # очередь подключения освободилась
            time.sleep(0.02)
        check(e.connected and e.bg_busy(), "подключено, пока долгая задача ещё идёт")
        st = e.state()
        check(st["busy"].startswith("Подбираю") and st["conn_busy"] == "", f"состояние для интерфейса: {st['busy']!r} / {st['conn_busy']!r}")
        check(e.run_task("Подключаюсь", e.connect, slow, lane="conn"), "смена сервера во время долгой задачи")
        t0 = time.time()
        while (e.conn_busy() or not e.current or e.current.key != slow.key) and time.time() - t0 < 5:
            time.sleep(0.02)
        check(e.current.key == slow.key and e.bg_busy(), "сервер сменился, долгая задача идёт дальше")
        check(e.run_task("Отключаюсь", e.disconnect, lane="conn"), "отключение во время долгой задачи")
        t0 = time.time()
        while e.connected and time.time() - t0 < 5:
            time.sleep(0.02)
        check(not e.connected, "отключилось")
        while e.is_busy() and time.time() - t0 < 10:
            time.sleep(0.05)
        check(done["bg"], "долгая задача дошла до конца — её не прервали")
        # «Остановить» останавливает долгую задачу (подключение сейчас не идёт)
        check(e.run_task("Подбираю стратегию zapret", long_job), "снова долгая задача")
        time.sleep(0.05)
        done["bg"] = False
        e.stop_current()
        t0 = time.time()
        while e.bg_busy() and time.time() - t0 < 5:
            time.sleep(0.02)
        check(not done["bg"] and not e.bg_busy(), "«Остановить» прервал долгую задачу")
        wait_idle(e)
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Движок 1.35: «Стоп» — обе очереди, задача человека вытесняет автоматику, кнопка «Стоп» не пропадает")
def t_stop_preempt():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        state = {"bg": "", "conn": "", "user": False}

        def job(key, n=200):
            def run():
                for i in range(n):
                    if i == 3:
                        e.progress("Проверяю серверы (3)")  # шаг задачи — название кнопки от него не меняется
                    e.check_stop()
                    time.sleep(0.02)
                state[key] = "done"
            return run

        # автоматика в фоне, человек нажал свою задачу — автоматика останавливается, задача человека идёт
        check(e.run_task("Автообновление списков сайтов", job("bg")), "автоматика запущена")
        time.sleep(0.1)
        check(not e.run_task("Обновляю списки", lambda: None), "автоматика не вытесняет автоматику")
        check(e.run_task("Автонастройка", lambda: state.update(user=True), user=True),
              "задача человека принята, хоть очередь и занята")
        t0 = time.time()
        while not state["user"] and time.time() - t0 < 5:
            time.sleep(0.02)
        check(state["user"] and state["bg"] != "done", "автоматику остановили, задача человека выполнилась")
        wait_idle(e)
        # задачу человека не вытесняет ни автоматика, ни другая задача человека
        check(e.run_task("Автонастройка", job("bg"), user=True), "задача человека")
        time.sleep(0.15)
        check(e._busy_kind() == "auto", f"«Остановить» остаётся на «Автонастройке» и на шаге проверки: {e._busy_kind()}")
        check(not e.run_task("Проверяю серверы", lambda: None, user=True), "вторая задача человека ждёт")
        # «Стоп» останавливает и долгую задачу, и подключение
        check(e.run_task("Подключаюсь", job("conn"), lane="conn", user=True), "подключение идёт параллельно")
        time.sleep(0.1)
        e.stop_current()
        t0 = time.time()
        while e.is_busy() and time.time() - t0 < 5:
            time.sleep(0.02)
        check(not e.is_busy() and state["bg"] != "done" and state["conn"] != "done", "«Стоп» остановил обе очереди")
        check(e.busy_title == "" and e.conn_title == "", "названия задач очищены")
        check(not e.stop_event.is_set() and not e.conn_stop.is_set(),
              "после остановленной задачи «Стоп» не остаётся взведённым (иначе проверки монитора сразу «останавливаются»)")
        e.stop_event.set()
        check(not e.task_stop().is_set(), "вне задачи (монитор, автопилот) чужой «Стоп» не действует")
        e.stop_event.clear()
        # «Данные идут?» из монитора при взведённом «Стопе» фоновой задачи — настоящая проверка, а не «данные не идут»
        seen = []
        real = netutil.data_check
        netutil.data_check = lambda port, urls, **k: seen.append(k.get("stop_event")) or {"ok": True, "bytes": 1, "ms": 1, "error": ""}
        try:
            e.stop_event.set()
            check(e._data_ok()["ok"] and seen and not seen[0].is_set(), "проверка данных вне задачи не видит чужой «Стоп»")
        finally:
            netutil.data_check = real
            e.stop_event.clear()
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("1.35.1: адаптер TUN остался от прошлого раза — помощник убирает его, TUN включается со второй попытки")
def t_tun_adapter_taken():
    from pult import tun as tunmod, admin_helper
    check(tunmod.adapter_taken("Xray TUN: app/proxyman/inbound: failed to start proxy > proxy/tun: unable to set ips > The object already exists."),
          "1.39.3: адрес TUN занят старым адаптером — тоже убрать и включить заново")
    check(tunmod.adapter_taken("Xray TUN: app/proxyman/inbound: failed to start proxy > Cannot create a file when that file already exists."),
          "ошибка Wintun узнаётся")
    check(tunmod.adapter_taken("Failed to setup adapter (problem code: 0x1F, ntstatus: 0xC0000035)") and not tunmod.adapter_taken("timeout"),
          "и по коду; другие ошибки — нет")
    h = admin_helper.Helper("t", {}, 0, tempfile.gettempdir())
    check(h._check_run("tun_cleanup", []) == "" and h._check_run("tun_cleanup", ["x"]) != "", "помощник: без параметров")
    check("pnputil.exe /remove-device" in admin_helper.TUN_CLEANUP_PS and "NetConnectionID='VedomyjVPN'" in admin_helper.TUN_CLEANUP_PS,
          "скрипт убирает только свой адаптер и призраки Wintun")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        srv = e.servers[0]
        calls, runs = [], []
        e.tun_supported = True
        e.settings.update(tun_enabled=True, tun_engine="xray")
        e._tun_engines = lambda server: ["xray"]

        def fake_start(server, exe, wait, engine):
            calls.append(engine)
            if engine and len(calls) == 1:
                raise RuntimeError("Xray TUN: failed to start proxy > Cannot create a file when that file already exists.")
        e._start_with = fake_start
        e.admin.run = lambda kind, args, timeout=40.0: runs.append(kind) or {"ok": True, "removed": ["SWD\\WINTUN\\{X}"]}
        real_sleep = engmod.time.sleep
        engmod.time.sleep = lambda s: None
        try:
            e._start_core(srv, e.paths.xray, [])
        finally:
            engmod.time.sleep = real_sleep
        check(runs == ["tun_cleanup"] and calls == ["xray", "xray"], f"убрал адаптер и включил TUN снова: {runs} {calls}")
        check(not any(p["key"] == "tun" for p in e.problems_list()), "«!» про TUN нет")
        # убрать не вышло — как раньше: системный прокси и «!»
        calls.clear(); runs.clear()
        e._start_with = lambda server, exe, wait, engine: calls.append(engine) or (
            (_ for _ in ()).throw(RuntimeError("Cannot create a file when that file already exists")) if engine else None)
        e.admin.run = lambda kind, args, timeout=40.0: runs.append(kind) or {"ok": True, "removed": []}
        e._start_core(srv, e.paths.xray, [])
        check(runs == ["tun_cleanup"] and calls == ["xray", None], f"не убралось — через системный прокси: {calls}")
        check(any(p["key"] == "tun" for p in e.problems_list()), "и «!» с причиной")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("1.35.1 AmneziaWG: движок из файла в «Загрузках», понятная причина, если интернет через туннель не пошёл")
def t_awg_file_verify():
    from pult import amneziawg as awgmod, update as updmod
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old = (updmod.download_dirs, netutil.http_ping)
    try:
        dl = os.path.join(tmp, "Загрузки")
        os.makedirs(dl)
        for n in ("amneziawg-amd64-1.0.0.msi", "amneziawg-amd64-2.0.1 (1).msi", "amneziawg-arm64-9.0.0.msi",
                  "amneziawg-amd64-2.0.1.msi.exe", "evil-amneziawg-amd64-3.0.0.msi"):
            with open(os.path.join(dl, n), "wb") as f:
                f.write(b"msi")
        found = awgmod.find_msi_files([dl, os.path.join(tmp, "нет")], "amd64")
        check([os.path.basename(x) for x in found] == ["amneziawg-amd64-2.0.1 (1).msi", "amneziawg-amd64-1.0.0.msi"],
              f"установщик из «Загрузок»: только официальное имя, новые первыми: {found}")
        check(awgmod.handshake_state("x vedomyj: Sending handshake initiation\nx vedomyj: Handshake did not complete after 5 seconds", "vedomyj") == "none"
              and awgmod.handshake_state("vedomyj: Received handshake response", "vedomyj") == "ok"
              and awgmod.handshake_state("", "vedomyj") == "", "журнал клиента: рукопожатие было или нет")
        e = make_engine(tmp)
        e.startup()
        updmod.download_dirs = lambda: [dl]
        runs = []

        def fake_run(kind, args, timeout=40.0):
            runs.append((kind, list(args)))
            if kind == "awg_unpack":
                check(os.path.dirname(args[0]) == e.awg.folder and os.path.basename(args[0]) == "amneziawg-amd64-2.0.1.msi",
                      f"установщик скопирован в папку программы под своим именем: {args}")
                return {"ok": True}
            if kind == "awg_log":
                return {"ok": True, "log": runs_log[0]}
            return {"ok": True}
        e.admin.run = fake_run
        e.awg.refresh = lambda: True
        check(e.awg_from_file() == "2.0.1" and e.settings["awg_engine_ver"] == "2.0.1", "движок из файла готов")
        check(os.path.isfile(os.path.join(dl, "amneziawg-amd64-2.0.1 (1).msi")), "файл в «Загрузках» не трогается")
        check("awg_from_file" in e.PROBLEM_ACTIONS, "кнопка «Взять из «Загрузок»» разрешена")
        # интернет через туннель не пошёл
        e.awg_verify_on = True
        e.AWG_VERIFY_FOR = 0.2
        netutil.http_ping = lambda *a, **k: {"ok": False, "error": "нет ответа"}
        runs_log = ["2026 vedomyj: Sending handshake initiation\n2026 vedomyj: Handshake did not complete after 5 seconds, retrying"]
        srv = links.parse_link("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=x&sni=a#A")
        downs = []
        e._awg_down = lambda: downs.append(1)
        try:
            e._awg_verify(srv)
            check(False, "без рукопожатия — ошибка")
        except RuntimeError as exc:
            check("рукопожатие" in str(exc) and "свежий конфиг" in str(exc) and downs, f"понятная причина, туннель выключен: {exc}")
        runs_log[0] = "vedomyj: Received handshake response"
        downs.clear()
        e._awg_verify(srv)
        probs = {p["key"]: p for p in e.problems_list()}
        check("awg_dead" in probs and not downs, "сервер ответил, сайты не идут — «!», туннель не выключается")
        netutil.http_ping = lambda *a, **k: {"ok": True, "ping_ms": 50}
        e._awg_verify(srv)
        check("awg_dead" not in {p["key"] for p in e.problems_list()}, "интернет пошёл — «!» уходит")
    finally:
        updmod.download_dirs, netutil.http_ping = old
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("1.35: остатки прерванной «Проверки всего» убираются; метка запуска")
def t_livecheck_leftovers():
    from pult import unload
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        check(unload.livecheck_state(tmp) == "", "проверки не было")
        base = unload.livecheck_dir(tmp)
        os.makedirs(os.path.join(base, "data"))
        with open(os.path.join(base, "data", "settings.json"), "w") as f:
            f.write("{}")
        check(unload.livecheck_state(tmp) == "leftover", "папка без метки — остатки")
        with open(unload.livecheck_mark(tmp), "w") as f:
            json.dump({"pid": 0x7FFFFFF0, "awg": True}, f)
        check(unload.livecheck_state(tmp) == "leftover", "метка мёртвого процесса — остатки")
        if sys.platform != "win32":
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                with open(unload.livecheck_mark(tmp), "w") as f:
                    json.dump({"pid": child.pid}, f)
                check(unload.livecheck_state(tmp) == "running", "живой Python по метке — проверка идёт")
                sl = subprocess.Popen(["sleep", "30"])
                with open(unload.livecheck_mark(tmp), "w") as f:
                    json.dump({"pid": sl.pid}, f)
                check(unload.livecheck_state(tmp) == "leftover", "номер процесса достался не Python — это остатки")
                sl.kill()
            finally:
                child.kill()
        killed = []
        procs = [(11, os.path.join(tmp, "bin", "xray.exe")), (12, os.path.join(tmp, "bin", "byedpi", "ciadpi.exe")),
                 (13, os.path.join(tmp, "binx", "xray.exe")), (14, r"C:\Other\xray.exe"), (15, "")]
        names = unload.kill_in_dir(os.path.join(tmp, "bin"), {12}, procs, killer=lambda pid: killed.append(pid) or True)
        check(killed == [11] and names == ["xray.exe"], f"закрыты только наши процессы из bin: {killed}")
        with open(unload.livecheck_mark(tmp), "w") as f:
            json.dump({"pid": 0x7FFFFFF0}, f)
        os.makedirs(os.path.join(tmp, "data", "reports"))
        with open(os.path.join(tmp, "data", "reports", "live-check-20261208-1000.txt"), "w", encoding="utf-8") as f:
            f.write("отчёт")
        e = make_engine(tmp)
        e.startup()  # уборка — первым шагом запуска
        check(os.path.isfile(os.path.join(tmp, "Отчёты", "live-check-20261208-1000.txt"))
              and not os.path.exists(os.path.join(tmp, "data", "reports")), "старые отчёты переехали в «Отчёты»")
        check(not os.path.exists(base), "копия data с подписками удалена при запуске программы")
        check(any("прерванной «Проверки всего»" in x for x in list(e.logs)), "в журнале — что убрано")
        check(not e.livecheck_cleanup(), "второй раз убирать нечего")
        # движок самой проверки (data — копия) ничего не убирает
        e2 = engmod.Engine(tmp, lambda *a, **k: None, data_dir=os.path.join(tmp, "data", "livecheck", "data"))
        os.makedirs(base, exist_ok=True)
        check(not e2.livecheck_cleanup() and os.path.isdir(base), "проверка не убирает сама себя")
        shutil.rmtree(base, ignore_errors=True)
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Движок: кнопка «Стоп» прерывает проверку")
def t_engine_cancel():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        DEAD.update({"fast.example", "slow.example"})  # все серверы «висят» — проверка длилась бы долго
        t0 = time.time()
        e.run_task("Проверяю серверы", e.test_all)
        time.sleep(0.5)
        e.stop_event.set()
        wait_idle(e, 15)
        check(time.time() - t0 < 6, "проверка не остановилась быстро")
        check(any(ev == "info" for ev, _ in e.events), "нет сообщения «Остановлено»")
        check(not any(s.result.get("testing") for s in e.servers), "после остановки остались серверы «проверяю…»")
        e.shutdown()
    finally:
        DEAD.clear()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Автопилот: сервер завис → переключение на запасной без перезапуска")
def t_engine_failover():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        e = make_engine(tmp)
        e.settings["autopilot"] = True
        e._monitor_tick = lambda tick: None  # проверку связи тест делает сам (см. t_ladder)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.connect(e.best())
        HEALTH_PORT["port"] = e.ports["health"]
        first = e.current.name
        DEAD.add(e.current.address)
        BEHAVIOR[e.ports["health"]] = "dead"
        wait_idle(e, 30)  # фоновые задачи после подключения: пока очередь занята, автопилот ждёт
        for _ in range(2):
            e._health_check()
        wait_idle(e, 30)
        check(e.connected and e.current.name != first, f"не переключился (остался {e.current.name})")
        r = netutil.http_ping(e.settings["ping_host"], "/generate_204", e.ports["health"], rounds=1, timeout=3)
        check(r["ok"], "после переключения нет связи")
        check("server_down" not in e.problems, "проблема «сервер не отвечает» не снялась после переключения")
        e.shutdown()
    finally:
        DEAD.clear()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Лестница: другой отпечаток TLS, «подключено, но пусто», память сети, без петли, сторож данных")
def t_ladder():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    real_check_all = engmod.services.check_all
    try:
        e = make_engine(tmp)
        e.settings["autopilot"] = True
        # всё фоновое тест делает сам: монитор запустил бы вторую лестницу параллельно с той, что вызывает
        # тест напрямую (в программе так не бывает — лестница всегда идёт в очереди подключения)
        e._monitor_tick = lambda tick: None
        e.may_switch = lambda reason="": ""  # правила диспетчера проверяет t_dispatcher; здесь — сама лестница
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers("\n".join([
            f"vless://51111111-1111-4111-8111-111111111111@fpblocked.example:443{q}&fp=chrome#FP",
            f"vless://52222222-2222-4222-8222-222222222222@empty.example:443{q}#Empty",
            f"vless://53333333-3333-4333-8333-333333333333@backup.example:443{q}#Backup",
            f"vless://54444444-4444-4444-8444-444444444444@backup.example:8443{q}#Backup2"]))
        wait_idle(e)
        by = {x.name: x for x in e.servers}
        r403 = netutil.data_check(None, [f"http://127.0.0.1:{WEB}/403", f"http://127.0.0.1:{WEB}/403"], timeout=2)
        check(r403["ok"] and r403.get("inconclusive"), f"проверочный адрес недоступен — сервер не бракуется: {r403}")
        rdead = netutil.data_check(None, ["http://127.0.0.1:1/", "http://127.0.0.1:1/x"], timeout=2)
        check(not rdead["ok"] and not rdead.get("inconclusive"), f"соединение не открывается — данные не идут: {rdead}")
        # проверка серверов: Chrome режут — другой отпечаток помогает и запоминается
        e.test_all()
        fp = by["FP"]
        check(fp.result.get("ok") and fp.result.get("fp") == "firefox", f"отпечаток подобран: {fp.result}")
        check(any("Другой отпечаток TLS помог 1" in x for x in e.logs_view()), "в журнале — что помогло")
        info = next(x for x in e.state()["servers"] if x["key"] == fp.key)
        check(info["fp"] == "firefox", "окно видит подобранный отпечаток")
        cfg = xray.build_test_config([fp], [12345])
        check(cfg["outbounds"][0]["streamSettings"]["realitySettings"]["fingerprint"] == "firefox", "в настройках ядра")
        # «подключено, но пусто»: пинг проходит, данные нет — лестница уходит на другой сервер
        check(by["Empty"].result.get("ok"), "по пингу пустой сервер выглядит рабочим")
        e.connect(by["Empty"])
        HEALTH_PORT["port"] = e.ports["health"]
        check(not e._data_ok()["ok"], "данные через пустой сервер не идут")
        e.failover("данные через сервер не идут")
        check(e.connected and e.current.key != by["Empty"].key and e._data_ok()["ok"],
              f"лестница нашла сервер, через который идут данные: {e.current.name}")
        logs = " | ".join(e.logs_view())
        check("Лестница: данные пошли" in logs, f"в журнале шаг лестницы: {logs[-600:]}")
        nid = e._net_id()
        check(nid and e.settings["net_ways"].get(nid, {}).get("server") == e.current.key, "способ запомнен для сети")
        # «Подключено, но пусто» после переключения тоже ловится: _switch_to проверяет данные, а не только пинг
        check(not e._switch_to(by["Empty"]), "на пустой сервер не переключаемся")
        check(by["Empty"].result.get("status") == "нет данных", f"пометка сервера: {by['Empty'].result}")
        # отпечаток Chrome заблокировали у текущего сервера — шаг «другой отпечаток» на том же сервере
        fp.result.pop("fp", None)
        e.settings["net_ways"] = {}  # без памяти сети: проверяем именно шаг «другой отпечаток»
        e.connect(fp)
        HEALTH_PORT["port"] = e.ports["health"]
        check(not e._data_ok()["ok"], "с Chrome данные не идут")
        e.failover("сервер перестал отвечать")
        check(e.current.key == fp.key and fp.result.get("fp") == "firefox" and e._data_ok()["ok"],
              f"тот же сервер с другим отпечатком: {e.current.name} {fp.result.get('fp')}")
        check("Лестница: данные пошли — отпечаток firefox" in " | ".join(e.logs_view()), "шаг «отпечаток» в журнале")
        check(e.state()["ladder"]["way"] == "отпечаток firefox", f"способ в окне: {e.state()['ladder']}")
        # память сети: в этой сети работал Backup — при смене сети программа сразу берёт его
        e.settings["net_ways"][nid] = {"server": by["Backup"].key, "fp": "", "mask": 0, "at": time.time()}
        e._apply_net_way()
        check(e.current.key == by["Backup"].key, f"способ из памяти сети: {e.current.name}")
        # другой вход того же сервера (шаг 5): основной вход Backup режут, второй порт работает
        DEAD.add("backup.example")
        engmod.services.check_all = lambda paths, svcs=None, on_result=None, stop_event=None: {
            s["name"]: {"direct": {"state": "ok" if s["name"] in ("Google", "Telegram") else "blocked"}} for s in svcs or []}
        # ничего не работает: без петли, «что работает напрямую», повтор позже
        DEAD.update({"fpblocked.example", "empty.example"})
        e.failover("сервер перестал отвечать")
        st = e.state()["ladder"]
        ww = st["what_works"] or {}
        check(any(p["key"] == "no_working" for p in e.problems_list()), "«все серверы недоступны»")
        check(st["retry_at"] > time.time() + 60 and [i["name"] for i in ww.get("items", []) if i["ok"]] == ["Google", "Telegram"],
              f"пауза и «что работает напрямую»: {st}")
        real_ping = netutil.http_ping
        netutil.http_ping = lambda *a, **k: {"ok": False, "error": "нет ответа", "ping_ms": None, "delay_ms": None}
        try:
            for _ in range(3):
                e._health_check()
        finally:
            netutil.http_ping = real_ping
        check(not e.conn_busy(), "во время паузы лестница не крутится по кругу")
        DEAD.clear()
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        ui.dispatch("ladder_retry", {})
        wait_idle(e, 60)
        check(e.connected and e._data_ok()["ok"] and not e.state()["ladder"]["what_works"]
              and not any(p["key"] == "no_working" for p in e.problems_list()), "«Попробовать сейчас» — снова работает")
        # окно «Состояние»: данные, последнее действие лестницы, «Проверить всё»
        ui.dispatch("data_check", {})
        wait_idle(e)
        lad = e.state()["ladder"]
        check(lad["data"] and lad["data"]["ok"] and lad["data"]["ms"] is not None, f"данные в окне: {lad['data']}")
        check(lad["last"] and lad["last"]["ok"] and lad["last"]["text"].startswith("данные пошли"), f"последнее действие: {lad['last']}")
        calls = []
        e.cert_check = lambda quick=False: calls.append("certs")
        e.leak_test = lambda: calls.append("leaks")
        ui.dispatch("health_check", {})
        wait_idle(e)
        del e.cert_check, e.leak_test
        check(calls == ["certs", "leaks"] and e.state()["busy_kind"] == "", f"«Проверить всё»: {calls}")
        # сторож данных: уходит, а не приходит 15 секунд — проверка данных и лестница
        e._poll_stats = lambda: None  # скорость задаёт тест: монитор не должен «увидеть» входящие данные
        e.connect(by["Empty"])
        HEALTH_PORT["port"] = e.ports["health"]
        wait_idle(e)
        check(e.current.key == by["Empty"].key, f"снова на пустом: {e.current.name}")
        e._silent_checked = 0
        t0 = time.monotonic()
        e._data_watch(5000, 0, t0)
        e._data_watch(5000, 0, t0 + 31)  # 30 с тишины (диспетчер)
        time.sleep(0.3)
        wait_idle(e, 60)
        check(any("Сторож данных" in x for x in e.logs_view()) and e.current.key != by["Empty"].key,
              f"сторож заметил тишину и сменил сервер: {e.current.name}")
        # выключатели: без подбора отпечатка подобранные убираются; память сетей забывается
        ui.dispatch("auto_flags", {"fp_auto": False})
        wait_idle(e)
        check(not any((x.result or {}).get("fp") for x in e.servers) and e.state()["settings"]["fp_auto"] is False,
              "подбор отпечатка выключается")
        ui.dispatch("net_memory_clear", {})
        check(e.state()["ladder"]["count"] == 0, "память сетей очищается")
    finally:
        engmod.services.check_all = real_check_all
        DEAD.clear()
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Сервисы: проверка и автоисправление маршрутов")
def t_services():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    old = services.SERVICES
    try:
        services.SERVICES = [
            {"name": "Google", "urls": [f"http://127.0.0.1:{WEB}/generate_204"], "domains": ["google.com"]},
            {"name": "Госуслуги", "urls": [f"http://127.0.0.1:{WEB}/403"], "russian": True, "domains": ["gosuslugi.ru"]},
        ]
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.connect(e.best())
        res = e.check_services()
        check(res["Google"]["current"]["state"] == "ok", "Google должен открываться")
        check(res["Госуслуги"]["current"]["state"] == "region", "403 у российского сайта = закрыт для страны")
        check("services" not in e.problems,
              "российский сайт, который и напрямую отвечает 403 (защита от ботов), — не проблема программы")
        # сертификат, которому Python не доверяет (российский УЦ, строгий режим Python 3.13): сайт всё равно отвечает
        orig_opener = services._opener

        class _CertFail:
            def open(self, req, timeout=None):
                raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))
        services._opener = lambda port: _CertFail()
        try:
            r = services.check_url("https://online.sberbank.ru/", None, True)
        finally:
            services._opener = orig_opener
        check(r["state"] == "ok", f"ошибка сертификата не значит «заблокировано»: {r}")
        ctx = netutil.ssl_context()
        check(ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname, "сертификаты по-прежнему проверяются")
        check(not (ctx.verify_flags & getattr(ssl, "VERIFY_X509_STRICT", 0)), "без сверхстрогого режима Python 3.13")
        fake = {"Google": {"direct": {"state": "blocked"}, "vpn": {"state": "ok"}, "current": {"state": "blocked"}},
                "Госуслуги": {"direct": {"state": "ok"}, "vpn": {"state": "region"}, "current": {"state": "region"}}}
        changes = e.autofix(fake)
        check(len(changes) == 2 and "google.com" in e.settings["proxy_list"] and "gosuslugi.ru" in e.settings["direct_list"],
              "автоисправление")
        e.set_service_route("Google", "auto")
        check("google.com" not in e.settings["proxy_list"], "маршрут сервиса не сбросился")
        e.shutdown()
    finally:
        services.SERVICES = old
        shutil.rmtree(tmp, ignore_errors=True)


@case("Самопроверка выводит отчёт и в русской Windows (кодировка cp1251)")
def t_selftest_encoding():
    import subprocess
    app = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = ("import sys, pult.selftest as st; "
            "st.run_all = lambda: {'results': [{'name': 'подписка \u2192 проверка', 'ok': True}], "
            "'total': 1, 'failed': 0, 'seconds': 0}; sys.argv = ['x', '--json']; st.main()")
    env = dict(os.environ, PYTHONIOENCODING="cp1251")
    env.pop("PYTHONUTF8", None)
    p = subprocess.run([sys.executable, "-c", code], cwd=app, capture_output=True, env=env, timeout=60)
    lines = p.stdout.decode("utf-8", "replace").strip().splitlines()
    check(lines and json.loads(lines[-1])["results"][0]["name"] == "подписка \u2192 проверка",
          "отчёт самопроверки не вывелся: " + p.stderr.decode("utf-8", "replace")[-300:])
    bad, outside = services.split_failures({
        "Сбербанк": {"direct": {"state": "blocked"}, "current": {"state": "blocked", "detail": "x"}},
        "Госуслуги": {"direct": {"state": "ok"}, "current": {"state": "region"}},
        "YouTube": {"direct": {"state": "blocked"}, "current": {"state": "blocked"}}})
    check(bad == ["Госуслуги", "YouTube"] and outside == ["Сбербанк (x)"], f"разбор неудач: {bad} {outside}")


@case("Ядро скачано — предупреждение «не скачано» сразу пропадает")
def t_core_missing():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    old = xray.download_xray
    try:
        e = make_engine(tmp)
        os.remove(e.paths.xray)
        e._check_files()
        check("xray_missing" in e.problems, "без ядра должно быть предупреждение")

        def fake_download(paths, proxy_port=None, install=True):
            open(paths.xray, "w").close()
        xray.download_xray = fake_download
        e.update_xray()
        check("xray_missing" not in e.problems, "после скачивания ядра предупреждение должно исчезнуть сразу")
        e.shutdown()
    finally:
        xray.download_xray = old
        shutil.rmtree(tmp, ignore_errors=True)


@case("Автоподбор для сайтов: не открылся напрямую — сам в VPN; закрыт для страны — на другой сервер; на лету")
def t_auto_routes():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_check, old_api, old_stall = services.check_url, xray.api_command, services.stall_test
    calls, probes = [], []
    try:
        def fake_stall(host, proxy_port=None, **kw):
            direct = proxy_port in (None, e._direct_http())
            if host.endswith("freeze.example") and direct:
                return {"state": services.STALL_STALL, "bytes": 16000, "detail": "соединение замирает после 15 КБ", "ms": 4000}
            return {"state": services.STALL_OK, "bytes": 70000, "detail": "68 КБ за 300 мс", "ms": 300}
        services.stall_test = fake_stall
        e = make_engine(tmp)
        e.startup()
        e.settings["mode"] = "smart"  # автоподбор нужен в экономном режиме: там обычные сайты идут напрямую
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        e.connect(e.best())
        check(e.connected, "подключено")
        health = e.ports["health"]

        def fake_check(url, port, region_sensitive, timeout=10.0):
            host = url.split("/")[2]
            probes.append((host, "direct" if port in (None, e._direct_http()) else "vpn" if port == health else "other"))
            if port in (None, e._direct_http()):  # напрямую
                return {"state": services.BLOCKED if host.endswith("blocked.example") else services.OK, "detail": "x", "ms": 1}
            if port == health:  # через текущий сервер
                return {"state": services.REGION if host.endswith("region.example") else services.OK, "detail": "403", "ms": 1}
            return {"state": services.OK, "detail": "ok", "ms": 1}  # через другой сервер (временное ядро)
        services.check_url = fake_check

        def rec_api(paths, port, args, exe=None):
            if args[0] in ("adrules", "ado"):
                with open(args[-1], encoding="utf-8") as f:
                    calls.append((args[0], json.load(f)))
            return old_api(paths, port, args, exe)
        xray.api_command = rec_api

        # открыли новый сайт — напрямую он не открывается
        e._auto_offer("www.site.blocked.example", "direct", 443)
        e._auto_offer("ok.example.org", "direct", 443)
        e._auto_offer("cdn.region.example", "proxy", 443)
        e._auto_offer("youtube.com", "direct", 443)  # обход/встроенные — нет; но и не проверять повторно
        e._auto_offer("img.freeze.example", "direct", 443)  # открывается, но качать не даёт (картинки, видео)
        e._auto_offer("d111.cloudfront.net", "direct", 443)  # общий CDN — правило на сам адрес, не на весь CDN
        deadline = time.time() + 15
        while time.time() < deadline and (e._auto_q or e._auto_queued):
            time.sleep(0.05)
        auto = e.settings["auto_sites"]
        check(auto.get("blocked.example", {}).get("via") == "proxy", f"не открылся напрямую — в VPN: {auto}")
        check(auto.get("region.example", {}).get("via") == "server", f"закрыт для страны — другой сервер: {auto}")
        check("example.org" not in auto and "example.org" in e.settings["auto_seen"], "открывается — правила не нужно")
        check(auto.get("freeze.example", {}).get("via") == "proxy" and "картинки" in auto["freeze.example"]["why"],
              f"открывается, но зависает после первых килобайт — в VPN: {auto.get('freeze.example')}")
        check("d111.cloudfront.net" in e.settings["auto_seen"] and "cloudfront.net" not in e.settings["auto_seen"],
              "общий CDN проверяется по своему адресу")
        check(not any(h.endswith("region.example") and how == "direct" for h, how in probes),
              "сайт, который идёт через VPN, напрямую не проверялся (провайдер его не видит)")
        rules = [c[1]["routing"]["rules"][0] for c in calls if c[0] == "adrules"]
        check(any(r.get("domain") == ["domain:blocked.example"] and _ot(r) == "proxy" for r in rules),
              f"правило добавлено на лету через API ядра: {rules}")
        check(any(c[0] == "ado" for c in calls), "для другого сервера на лету добавлен его выход")
        # повторно тот же сайт не проверяется
        n = len(probes)
        e._auto_offer("other.ok.example.org", "direct", 443)
        e._auto_offer("x.blocked.example", "direct", 443)
        time.sleep(0.3)
        check(len(probes) == n, "уже проверенные сайты не проверяются снова")
        # своё правило главнее автоподбора
        e.route_site("blocked.example", "direct", main_domain=False)
        plan = e._route_plan(e.current, e.proc.exe)
        check(not any(r.get("auto") and "domain:blocked.example" in r["domains"] for r in plan), "своё правило главнее")
        check(any(r.get("auto") and "domain:region.example" in r["domains"] and r["tag"].startswith("pin") for r in plan),
              "автоправило «другой сервер» в настройках ядра")
        st_ = e.settings
        text = json.dumps(routing.build_rules("smart", st_.get("proxy_list", ""), st_.get("direct_list", ""),
                                              st_.get("block_list", ""), use_geo=True, routes=plan))
        check(text.index("domain:region.example") < text.index("geosite:ru-blocked"), "автоправила — до встроенных списков")
        st = e.state()["auto"]
        check(st["enabled"] and any(x["site"] == "region.example" for x in st["items"]), f"состояние для интерфейса: {st}")
        e.auto_forget("region.example")
        check("region.example" not in e.settings["auto_sites"] and e.settings["auto_seen"]["region.example"].get("ignore"),
              "убранное правило больше само не вернётся")
        # сбой сети: напрямую не открывается ничего — в VPN всё подряд не уезжает
        services.check_url = lambda url, port, region_sensitive, timeout=10.0: {"state": services.BLOCKED if port in (None, e._direct_http())
                                                                 else services.OK, "detail": "x", "ms": 1}
        e._auto_offer("new.down.example", "direct", 443)
        deadline = time.time() + 10
        while time.time() < deadline and (e._auto_q or e._auto_queued):
            time.sleep(0.05)
        check("down.example" not in e.settings["auto_sites"] and e._auto_pause_until > time.time(),
              "при сбое сети автоподбор ждёт, а не уводит всё в VPN")
        e.disconnect()
    finally:
        services.check_url, xray.api_command, services.stall_test = old_check, old_api, old_stall
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("«Сайт работает не полностью»: зависание после 16 КБ, адреса сайта, починка через VPN и другой сервер")
def t_repair_site():
    import socket as _s
    # сама проверка «качается ли» — на настоящих соединениях
    def serve(mode):
        srv = _s.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)

        def run():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return

                def handle(c=c):
                    sent = 0
                    try:
                        while True:
                            data = b""
                            while b"\r\n\r\n" not in data:
                                d = c.recv(4096)
                                if not d:
                                    return
                                data += d
                            body = b"x" * 5000
                            resp = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
                            for i in range(0, len(resp), 1000):
                                if mode == "freeze" and sent > 16000:
                                    time.sleep(5)
                                    return
                                c.sendall(resp[i:i + 1000])
                                sent += len(resp[i:i + 1000])
                            if mode == "close":
                                c.close()
                                return
                    except OSError:
                        pass
                    finally:
                        c.close()
                threading.Thread(target=handle, daemon=True).start()
        threading.Thread(target=run, daemon=True).start()
        return srv, srv.getsockname()[1]
    servers = []
    try:
        for mode, want in (("ok", services.STALL_OK), ("freeze", services.STALL_STALL), ("close", services.STALL_SMALL)):
            srv, port = serve(mode)
            servers.append(srv)
            r = services.stall_test("127.0.0.1", None, port=port, stall_s=1.5)
            check(r["state"] == want, f"проверка «качается ли» ({mode}): {r}")
        check(services.stall_test("127.0.0.1", None, port=1, stall_s=1)["state"] == services.STALL_FAIL, "не открывается совсем")
    finally:
        for srv in servers:
            srv.close()

    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_stall, old_api = services.stall_test, xray.api_command
    tested = []
    try:
        e = make_engine(tmp)
        e.settings["auto_routes"] = False  # фоновый автоподбор здесь не мешает
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        e.connect(e.best())
        health = e.ports["health"]

        def fake_stall(host, proxy_port=None, **kw):
            how = "direct" if proxy_port in (None, e._direct_http()) else "vpn" if proxy_port == health else "other"
            tested.append((host, how))
            if host == "img.cdnfreeze.example" and how == "direct":
                return {"state": services.STALL_STALL, "bytes": 16000, "detail": "соединение замирает после 15 КБ", "ms": 4000}
            if host == "video.region2.example" and how == "vpn":
                return {"state": services.STALL_FAIL, "bytes": 0, "detail": "сайт не отвечает", "ms": None}
            if host == "dead.example" or (host.endswith("cov.example") and how == "vpn"):
                return {"state": services.STALL_FAIL, "bytes": 0, "detail": "сайт не отвечает", "ms": None}
            return {"state": services.STALL_OK, "bytes": 70000, "detail": "68 КБ за 300 мс", "ms": 300}
        services.stall_test = fake_stall
        xray.api_command = lambda *a, **kw: ""
        now = time.time()
        for dt, h, out in ((-400, "unrelated.example", "direct"), (-30, "www.site.example", "direct"),
                           (-29, "img.cdnfreeze.example", "direct"), (-28, "video.region2.example", "proxy"),
                           (-27, "ads.tracker.example", "block"), (-26, "static.site.example", "direct")):
            e._host_log.append((now + dt, h, out))
            e.connections[h] = {"host": h, "count": 1, "route": out, "last": "", "port": 443}
        r = e.repair_site("https://www.site.example/page")
        hosts = {x["host"]: x for x in r["hosts"]}
        check(r["site"] == "site.example" and "unrelated.example" not in hosts and "img.cdnfreeze.example" in hosts,
              f"адреса, которые загружал сайт: {list(hosts)}")
        check(list(hosts)[:2] == ["www.site.example", "static.site.example"] or list(hosts)[0].endswith("site.example"),
              "сначала адреса самого сайта")
        check(hosts["img.cdnfreeze.example"]["fix"] == "proxy" and e.settings["auto_sites"]["cdnfreeze.example"]["via"] == "proxy",
              f"зависал напрямую — теперь через VPN: {hosts['img.cdnfreeze.example']}")
        check(hosts["video.region2.example"]["fix"] == "server" and e.settings["auto_sites"]["region2.example"]["via"] == "server",
              f"не работал через этот сервер — теперь через другой: {hosts['video.region2.example']}")
        check(hosts["ads.tracker.example"]["state"] == "blocked", "закрытый своим правилом адрес показан, но не трогается")
        check(not any(h == "video.region2.example" and how == "direct" for h, how in tested),
              "адрес, который шёл через VPN, напрямую не проверялся")
        check(r["fixed"] == 2 and "Починил 2" in r["verdict"], f"итог: {r['verdict']}")
        # сайт ещё не открывали — проверяется только он сам, и программа подсказывает открыть его
        r2 = e.repair_site("fresh.example")
        check(not r2["seen"] and r2["hosts"][0]["host"] == "fresh.example" and "Открой его" in r2["verdict"],
              f"сайт не открывали: {r2['verdict']}")
        # 1.32.1: у сайта своё правило, а текущий сервер не открывает ни его, ни его адреса — другой сервер открывает:
        # программа сама переключается на него (прежний — ниже в списке), а не пишет «рабочего пути нет»
        e.settings["proxy_list"] = "cov.example"
        now = time.time()
        for dt, h in ((-20, "www.cov.example"), (-19, "api.cov.example")):
            e._host_log.append((now + dt, h, "proxy"))
            e.connections[h] = {"host": h, "count": 1, "route": "proxy", "last": "", "port": 443}
        old_srv = e.current
        r3 = e.repair_site("https://www.cov.example/")
        h3 = {x["host"]: x for x in r3["hosts"]}
        check(e.connected and e.current.key != old_srv.key and h3["www.cov.example"]["fix"] == "switch",
              f"своё правило не мешает: переключился на рабочий сервер: {r3['verdict']}")
        check(old_srv.result.get("site_fail_until", 0) > time.time() and e._rank_key()(old_srv.result) >= 3000,
              "прежний сервер — ниже в списке на 6 часов")
        check("переключился" in r3["verdict"] and "рабочего пути" not in r3["verdict"], f"итог: {r3['verdict']}")
        nw = engmod.notworking.NotWorkingMixin._repair_step(h3["www.cov.example"])
        check("переключился" in nw, f"строка «Что проверено»: {nw}")
        try:
            e.disconnect()
            e.repair_site("site.example")
            check(False, "без VPN починка не запускается")
        except RuntimeError:
            pass
    finally:
        services.stall_test, xray.api_command = old_stall, old_api
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Приложения: свой путь для программы, подбор для Discord, торренты, старое ядро без правил по процессам")
def t_apps():
    from pult import apps, tun
    check(apps.clean_name("C:\\Users\\me\\AppData\\Local\\Discord\\app-1.0\\Discord.exe") == "Discord"
          and apps.clean_name("bad/../name<>") == "" and apps.rule_process("DiscordPTB") == ["Discord", "DiscordPTB", "DiscordCanary"],
          "имя процесса для правила")
    rows = [(10, "C:\\Program Files\\Discord\\Discord.exe", 3), (11, "C:\\Windows\\System32\\svchost.exe", 9),
            (12, "C:\\Games\\game.exe", 5), (13, "C:\\Discord\\Discord.exe", 2)]
    got = apps.running(lambda: rows)
    check([a["name"] for a in got] == ["Discord", "game"] and got[0]["conns"] == 5, f"приложения в сети: {got}")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_check, old_start = services.check_url, engmod.XrayProcess.start
    try:
        e = make_engine(tmp)
        e._apps_lister = lambda: rows
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        e.connect(e.best())
        e.apps_scan()
        st = e.apps_state()
        check(st["supported"] and [x["name"] for x in st["running"]] == ["Discord", "game"], f"список для выбора: {st['running']}")
        e.set_app_route("C:/Games/game.exe", "direct")
        e.set_app_route("qbittorrent", "block")
        other = next(x for x in e.servers if x.supported and x.key != e.current.key)
        e.set_app_route("Discord", f"server:{other.key}")
        plan = e._route_plan(e.current, e.proc.exe)
        procs = {tuple(r["process"]): r["tag"] for r in plan if r.get("app")}
        check(procs.get(("game",)) == "direct" and procs.get(("qbittorrent",)) == "block"
              and procs.get(("Discord", "DiscordPTB", "DiscordCanary"), "").startswith("pin"), f"правила приложений: {procs}")
        e.reconnect()
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        rules = cfg["routing"]["rules"]
        idx = lambda pred: next(i for i, r in enumerate(rules) if pred(r))  # noqa: E731
        check(rules[idx(lambda r: r.get("protocol") == ["bittorrent"])]["outboundTag"] == "direct", "торренты напрямую")
        check(not any(r.get("outboundTag") == "adblock" for r in rules), "блокировки рекламы больше нет (1.31)")
        st = e.apps_state()
        disc = next(x for x in st["items"] if x["name"] == "Discord")
        check("TUN" in disc["warn"] and disc["preset"] and disc["voice"], f"подсказка про TUN для Discord: {disc}")
        check([x["name"] for x in st["running"]] == [], "уже выбранные приложения не предлагаются снова")
        # sing-box: «напрямую» и «блок» — его собственными правилами
        sb = tun.singbox_config(10808, False, False, False, *e._tun_apps())
        sb_rules = sb["route"]["rules"]
        stk = lambda v: tun.singbox_config(10808, False, False, False, version=v)["inbounds"][0].get("stack")  # noqa: E731
        check(stk("1.14.9") == "gvisor" and stk("") == "gvisor" and stk("1.15.0") is None and stk("v1.16.2") is None,
              "sing-box до 1.15 — стек gvisor (системному стеку нужен брандмауэр), с 1.15 — свой стек без параметра")
        check({"process_name": ["game.exe"], "action": "route", "outbound": "direct"} in sb_rules
              and {"process_name": ["qbittorrent.exe"], "action": "reject"} in sb_rules, "sing-box: приложения мимо VPN и без сети")
        # торренты через VPN
        e.settings["torrent_route"] = "proxy"
        e.reconnect()
        with open(e.paths.run_config, encoding="utf-8") as f:
            check('"bittorrent"' not in f.read(), "торренты через VPN — отдельного правила нет")
        # «Подобрать» для Discord: напрямую не работает, через VPN работает
        services.check_url = lambda url, port, region_sensitive, timeout=10.0: {
            "state": services.BLOCKED if port in (None, e._direct_http()) else services.OK, "detail": "x", "ms": 1}
        r = e.pick_app("Discord")
        check(r["choice"] == "proxy" and e.settings["app_routes"]["Discord"]["via"] == "proxy" and "TUN" in r["verdict"],
              f"подбор для Discord: {r}")
        services.check_url = lambda url, port, region_sensitive, timeout=10.0: {"state": services.OK, "detail": "x", "ms": 1}
        check(e.pick_app("Discord")["choice"] == "direct", "напрямую работает — напрямую (быстрее)")
        # старое ядро не знает «process» — запускаемся без правил приложений
        def picky(self, config, *a, **kw):
            if '"process"' in json.dumps(config):
                raise engmod.XrayError("failed to build routing: unknown field process")
            return old_start(self, config, *a, **kw)
        engmod.XrayProcess.start = picky
        e.reconnect()
        check(e.connected and e._apps_off and any("обнови ядро" in x["warn"].lower() for x in e.apps_state()["items"]),
              "старое ядро — подключение без маршрутов приложений и подсказка обновить")
        engmod.XrayProcess.start = old_start
        e.set_app_route("game", "auto")
        check("game" not in e.settings["app_routes"], "убрать свой путь приложения")
        e.disconnect()
    finally:
        services.check_url, engmod.XrayProcess.start = old_check, old_start
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Мгновенное переключение: запасной сервер внутри ядра, проверка связи — на основном, старое ядро")
def t_failover():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_start = engmod.XrayProcess.start
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        e.connect(e.best())
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        obs = {o["tag"]: o for o in cfg["outbounds"]}
        bal = (cfg["routing"].get("balancers") or [{}])[0]
        check(bal.get("selector") == ["proxy"] and bal.get("fallbackTag") == "bk1" and "bk1" in obs,
              f"балансировщик с запасным сервером: {bal}")
        check(obs["bk1"] != obs["proxy"] and json.dumps(obs["bk1"].get("settings")) != json.dumps(obs["proxy"].get("settings")),
              "запасной — другой сервер")
        check(cfg["burstObservatory"]["subjectSelector"] == ["proxy", "bk1"]
              and cfg["burstObservatory"]["pingConfig"]["destination"].startswith("https://"), "ядро само проверяет оба")
        rules = cfg["routing"]["rules"]
        check(next(r for r in rules if r.get("inboundTag") == ["health-in"])["outboundTag"] == "proxy",
              "проверка связи программы — на основном сервере")
        check(not any(r.get("outboundTag") == "proxy" for r in rules if r.get("inboundTag") != ["health-in"])
              and any(r.get("balancerTag") == "failover" for r in rules), "«через VPN» — через балансировщик")
        check(all(not t.startswith(("proxy", "bk1")) or t in ("proxy", "bk1") for t in obs),
              f"вспомогательные выходы не попадают под выбор балансировщика: {list(obs)}")
        # выключили — обычные правила
        e.settings["failover"] = False
        e.reconnect()
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        check("balancers" not in cfg["routing"] and "burstObservatory" not in cfg, "выключено — без балансировщика")
        e.settings["failover"] = True
        # ядро не понимает балансировщик — подключение без него
        def picky(self, config, *a, **kw):
            if "burstObservatory" in config:
                raise engmod.XrayError("infra/conf: unknown config id: burstObservatory")
            return old_start(self, config, *a, **kw)
        engmod.XrayProcess.start = picky
        e.reconnect()
        check(e.connected and e._failover_off, "старое ядро — без запасного сервера внутри, но подключено")
        engmod.XrayProcess.start = old_start
        # подписка скоро закончится и кончается трафик — предупреждение заранее, раз в день
        meta = e.settings["subscriptions"][0]
        meta["usage"] = {"upload": 10, "download": 95 * 2 ** 30, "total": 100 * 2 ** 30, "expire": time.time() + 2 * 86400}
        e.tray_queue.clear()
        e._sub_alerts()
        keys = {p["key"]: p for p in e.problems_list()}
        check(f"sub_expire:{meta['id']}" in keys and f"sub_traffic:{meta['id']}" in keys and len(e.tray_queue) == 2,
              f"предупреждения о подписке: {list(keys)}")
        e._sub_alerts()
        check(len(e.tray_queue) == 2, "сообщение у трея — не чаще раза в день")
        meta["usage"]["expire"] = time.time() - 10
        e._sub_alerts()
        check(keys and next(p for p in e.problems_list() if p["key"] == f"sub_expire:{meta['id']}")["level"] == "error",
              "подписка закончилась — ошибка")
        e.settings["sub_alerts"] = False
        e._sub_alerts()
        check(not any(p["key"].startswith("sub_") for p in e.problems_list()), "выключили — предупреждений нет")
        e.disconnect()
    finally:
        engmod.XrayProcess.start = old_start
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Kill switch и профили сетей: VPN сломался — «через VPN» никуда; в открытом Wi-Fi — VPN сам и всё через него")
def t_kill_net():
    from pult import netprofile
    cafe = "    SSID                   : Cafe_Free\n    BSSID   : 1\n    Authentication         : Open\n    Cipher                 : None\n"
    home = "    SSID                   : Дом_5G\n    Проверка подлинности   : WPA2-Personal\n    Шифр                   : CCMP\n"
    check(netprofile.current(lambda: cafe) == {"kind": "wifi", "ssid": "Cafe_Free", "open": True}
          and netprofile.current(lambda: home)["open"] is False and netprofile.current(lambda: "")["kind"] == "wired",
          "определение сети (английская и русская Windows)")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        net = {"text": home}
        e._net_runner = lambda: net["text"]
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        srv = e.best()
        e.connect(srv)
        # kill switch выключен: переподключиться не вышло — честно отключаемся
        real_connect = e.connect

        def broken(server):
            raise RuntimeError("timeout")
        e.connect = broken
        try:
            e._recover(srv)
            check(False, "без kill switch ошибка должна дойти до задачи")
        except RuntimeError:
            pass
        check(not e.core_running and not e.kill_on, "без kill switch — отключено")
        e.connect = real_connect
        e.connect(srv)
        e.settings["kill_switch"] = True
        e.connect = broken
        e._recover(srv)
        check(e.kill_on and not e.connected and e.proc.alive(), "kill switch: ядро работает без сервера")
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        proxy = next(o for o in cfg["outbounds"] if o["tag"] == "proxy")
        check(proxy["protocol"] == "blackhole" and any(p["key"] == "kill_switch" for p in e.problems_list()),
              "«через VPN» — в никуда, и это видно")
        check(e.state()["kill_on"], "состояние для интерфейса")
        e.connect = real_connect
        e._kill_retry()
        check(e.connected and not e.kill_on and not any(p["key"] == "kill_switch" for p in e.problems_list()),
              "VPN снова работает — kill switch снят")
        e.connect = broken
        e._recover(srv)
        e.connect = real_connect
        e.disconnect()
        check(not e.kill_on and not e.core_running, "«Отключить» открывает интернет без VPN")
        e.settings["kill_switch"] = False
        # профили сетей: открытый Wi-Fi — VPN сам, всё через VPN, kill switch
        e._net_watch()
        check(e.net_profile["profile"] == "home" and not e.kill_switch_active(), "своя сеть — обычные настройки")
        net["text"] = cafe
        CAPTIVE["on"] = True  # кафе сначала просит войти: VPN и kill switch закрыли бы страницу входа
        try:
            e._net_watch()
            wait_idle(e)
            check(e.net_profile.get("captive") and not e.kill_switch_active() and not e.connected,
                  f"страница входа: ждём входа, ничего не закрываем: {e.net_profile}")
            check(any("просит войти" in m for m in MESSAGES), "человеку сказано, что делать")
        finally:
            CAPTIVE["on"] = False
        # ядро пропало (антивирус) — понятная причина; не запустилось из-за антивируса — тоже
        exe = e.paths.xray
        os.rename(exe, exe + ".bak")
        try:
            e._check_files()
            check(any(p["key"] == "xray_missing" and "антивирус" in p["title"] for p in e.problems_list()),
                  "пропавшее ядро — подсказка про антивирус")
        finally:
            os.rename(exe + ".bak", exe)
            e._check_files()
        err = OSError(22, "Operation did not complete successfully because the file contains a virus")
        err.winerror = 225
        check("антивирус" in xray.start_error(err, exe) and "антивирус" in xray.start_error(PermissionError(13, "x"), exe),
              "антивирус при запуске ядра")
        # часы: по заголовку Date сервера (здесь — местный, расхождения нет), сбитые часы — «!» с подсказкой
        skew = netutil.clock_skew()
        check(skew is not None and abs(skew) < 5, f"расхождение часов: {skew}")
        real_skew = netutil.clock_skew
        try:
            netutil.clock_skew = lambda timeout=6.0: -900.0
            e._clock_check()
            check(any(p["key"] == "clock" and "отстают на 15 мин" in p["title"] for p in e.problems_list()), "часы отстают")
            netutil.clock_skew = lambda timeout=6.0: 3.0
            e._clock_check()
            check(not any(p["key"] == "clock" for p in e.problems_list()), "часы точные — «!» убран")
        finally:
            netutil.clock_skew = real_skew
        e._net_watch()  # вошёл — обычная защита чужой сети
        wait_idle(e)
        check(any("Вход в сеть «Cafe_Free» выполнен" in m for m in MESSAGES), "вход замечен")
        check(e.net_profile["profile"] == "public" and e.kill_switch_active() and e.connected, f"чужая сеть: {e.net_profile}")
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        check(cfg["outbounds"][0]["tag"] == "proxy", "в чужой сети всё через VPN (по умолчанию — VPN)")
        check(e.state()["net"]["profile"] == "public", "интерфейс видит чужую сеть")
        e.net_mark("home")
        wait_idle(e)
        check(e.net_profile["profile"] == "home" and "Cafe_Free" in e.settings["net_trusted"], "отметил своей — своя")
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        check(cfg["outbounds"][0]["tag"] == ("direct" if e.settings["mode"] == "smart" else "proxy"),
              "в своей сети — снова выбранный режим")
        e.settings["net_trusted"] = []
        e.settings["net_profiles"] = False
        e._net_watch()
        check(e.net_profile["profile"] == "public" and not e.kill_switch_active(), "профили выключены — ничего не меняется")
        e.disconnect()
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Проверка утечек: адрес через VPN, DNS, WebRTC, IPv6")
def t_leaks():
    from pult import leaks
    import struct as _st
    # настоящий разбор ответа STUN (как WebRTC узнаёт адрес)
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))

    def stun_reply():
        data, addr = srv.recvfrom(2048)
        ip = _st.unpack("!I", socket.inet_aton("203.0.113.7"))[0] ^ 0x2112A442
        attr = _st.pack("!HHBBH", 0x0020, 8, 0, 1, 5000 ^ 0x2112) + _st.pack("!I", ip)
        srv.sendto(_st.pack("!HHI", 0x0101, len(attr), 0x2112A442) + data[8:20] + attr, addr)
    threading.Thread(target=stun_reply, daemon=True).start()
    check(leaks.stun_mapped(("127.0.0.1", srv.getsockname()[1]), timeout=3) == "203.0.113.7", "разбор ответа STUN")
    srv.close()
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    saved = (leaks.ip_info, leaks.dns_info, leaks.stun_mapped, leaks.ipv6_address)
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        try:
            e.leak_test()
            check(False, "без VPN проверка не запускается")
        except RuntimeError:
            pass
        e.connect(e.best())
        health = e.ports["health"]
        leaks.ip_info = lambda port: {"ip": "45.1.1.1", "isp": "Hosting", "country": "NL"} if port == health \
            else {"ip": "95.2.2.2", "isp": "Rostelecom", "country": "RU"}
        leaks.dns_info = lambda port: {"ip": "1.1.1.1", "geo": "Netherlands - Cloudflare"}
        leaks.stun_mapped = lambda *a, **k: "95.2.2.2"
        leaks.ipv6_address = lambda: ""
        r = e.leak_test()
        st = {x["title"]: x["state"] for x in r["items"]}
        check(st.get("Сайты через VPN видят адрес сервера, а не твой") == "ok", f"адрес через VPN: {st}")
        check(st.get("WebRTC в браузере может показать сайтам настоящий адрес") == "warn", "WebRTC в режиме прокси")
        check(any(x["state"] == "info" and "Российские сайты идут напрямую" in x["title"] for x in r["items"]),
              "подсказка: российские сайты напрямую")
        check(e.state()["leaks"]["warnings"] == 1 and r["errors"] == 0, f"итог: {r['errors']}/{r['warnings']}")
        logs = "\n".join(e.logs_view())
        check("95.2.2.2" not in logs and "45.1.1.1" not in logs, "адреса не попадают в журнал")
        leaks.ip_info = lambda port: {"ip": "95.2.2.2", "isp": "Rostelecom", "country": "RU"}
        check(e.leak_test()["errors"] >= 1, "VPN не меняет адрес — ошибка")
        e.disconnect()
    finally:
        leaks.ip_info, leaks.dns_info, leaks.stun_mapped, leaks.ipv6_address = saved
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Шифрование данных: подписки и пароли на диске, перенос на другой компьютер, удаление настроек ядра")
def t_secure():
    from pult import secure, settings as settings_mod
    key = {"k": 0x5A}
    xor = lambda b: bytes(x ^ key["k"] for x in b)  # noqa: E731
    old_backend, old_wipe = secure.BACKEND, xray.WIPE_CONFIGS
    secure.BACKEND = (lambda b: b"OK" + xor(b), lambda b: xor(b[2:]) if b[:2] == b"OK" and key["k"] == 0x5A else
                      (_ for _ in ()).throw(secure.SecureError("bad key")))
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        path = os.path.join(tmp, "settings.json")
        st = settings_mod.Settings(path)
        st["subscriptions"] = [{"id": "a", "url": "https://secret.example/sub/TOKEN123"}]
        st["proxies"] = [{"id": "p", "host": "1.2.3.4", "user": "me", "pass": "Very-Secret-Pw"}]
        st["mode"] = "vpn"
        st.save()
        raw = open(path, encoding="utf-8").read()
        check("TOKEN123" not in raw and "Very-Secret-Pw" not in raw and '"_secure": "VDMSEC1:' in raw and '"mode": "vpn"' in raw,
              "на диске секреты зашифрованы, остальное как есть")
        st2 = settings_mod.Settings(path)
        check(st2["subscriptions"][0]["url"].endswith("TOKEN123") and st2["proxies"][0]["pass"] == "Very-Secret-Pw"
              and not st2.secure_failed, "читается обратно")
        key["k"] = 0x11  # «другой компьютер»
        st3 = settings_mod.Settings(path)
        check(st3.secure_failed and st3["subscriptions"] == [], "на другом компьютере не расшифровать")
        st3["mode"] = "smart"
        st3.save()
        key["k"] = 0x5A
        check(settings_mod.Settings(path)["subscriptions"], "то, что не прочитали, не затирается")
        st4 = settings_mod.Settings(path)
        st4["encrypt_data"] = False
        st4.save()
        check("TOKEN123" in open(path, encoding="utf-8").read(), "шифрование можно выключить")
        # кэш подписки и настройки ядра
        e = make_engine(os.path.join(tmp, "app"))
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        cache = e._sub_cache(e.settings["subscriptions"][0]["id"])
        check(open(cache, encoding="utf-8").read().startswith(secure.PREFIX), "кэш подписки зашифрован")
        e2 = make_engine(os.path.join(tmp, "app"))
        e2.load_cached()
        check(len(e2.servers) == len(e.servers) > 0, "зашифрованный кэш читается")
        probe = os.path.join(tmp, "probe.json")
        open(probe, "w").close()
        xray.WIPE_CONFIGS = False
        xray.wipe(probe)
        check(os.path.exists(probe), "без шифрования настройки ядра остаются")
        xray.WIPE_CONFIGS = True
        xray.wipe(probe)
        check(not os.path.exists(probe), "с шифрованием настройки ядра удаляются после запуска")
        e.shutdown()
        e2.shutdown()
    finally:
        secure.BACKEND, xray.WIPE_CONFIGS = old_backend, old_wipe
        shutil.rmtree(tmp, ignore_errors=True)


@case("1.33 Обновление из Telegram-файла: подпись автора, «Загрузки», установка; ключи и пост для канала")
def t_update_file():
    import shutil as _sh
    import subprocess as _sp
    from pult import update
    if not os.path.isfile(os.path.join(APP_DIR, "build", "release_keys.py")):
        return  # 1.39.3: установленная программа — папки сборки нет, проверять нечего (проверяется при выпуске)
    sys.path.insert(0, os.path.join(APP_DIR, "build"))
    import make_keys
    import release_files
    old_key, old_dirs = dict(update.PUBLIC_KEY), update.download_dirs
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        # ключи: создаются один раз, второй раз — отказ (иначе старые версии не примут обновления)
        keys = os.path.join(tmp, "keys")
        info = make_keys.make(keys, release_bits=1024, android_bits=1024)
        names = sorted(os.listdir(keys))
        check(names == sorted(["release_key.json", "android_key.pk8", "android_cert.der", "Вставь в GitHub.txt"]),
              f"файлы ключей: {names}")
        howto = open(os.path.join(keys, "Вставь в GitHub.txt"), encoding="utf-8").read()
        check(all(x in howto for x in ("RELEASE_KEY = ", "ANDROID_SIGN_KEY = ", "ANDROID_SIGN_CERT = ")), "подсказка для GitHub")
        try:
            make_keys.make(keys, 1024, 1024)
            check(False, "ключи не должны перезаписываться")
        except FileExistsError:
            pass
        if _sh.which("openssl") and sys.platform != "win32":
            der = os.path.join(keys, "android_cert.der")
            pem = os.path.join(tmp, "c.pem")
            ok = _sp.run(["openssl", "x509", "-inform", "DER", "-in", der, "-out", pem], capture_output=True).returncode == 0
            ok = ok and b": OK" in _sp.run(["openssl", "verify", "-CAfile", pem, pem], capture_output=True).stdout
            ok = ok and _sp.run(["openssl", "pkey", "-inform", "DER", "-in", os.path.join(keys, "android_key.pk8"),
                                 "-check", "-noout"], capture_output=True).returncode == 0
            check(ok, "сертификат и ключ APK — правильные (openssl)")
        rel = json.load(open(os.path.join(keys, "release_key.json"), encoding="utf-8"))
        pub = {"n": int(rel["n"]), "e": int(rel["e"])}
        # файл обновления: собирается из папки программы, без data / python / bin
        app = os.path.join(tmp, "app")
        for rel_path, text in (("pult/hello133.txt", "новое"), ("main.py", "x"), ("data/settings.json", "{}"),
                               ("python/python.exe", "x"), ("bin/xray.exe", "x")):
            os.makedirs(os.path.dirname(os.path.join(app, rel_path)), exist_ok=True)
            with open(os.path.join(app, rel_path), "w", encoding="utf-8") as f:
                f.write(text)
        dl = os.path.join(tmp, "Downloads")
        os.makedirs(dl)
        good = os.path.join(dl, "VedomyjVPN-99.1.0-update (1).zip")  # Telegram при повторе добавляет « (1)»
        update.make_package(app, good, "99.1.0", "Что нового", rel)
        unsigned = os.path.join(dl, "Enigma-99.2.0-update.zip")  # 1.34: новое имя; старое (выше) тоже находится
        update.make_package(app, unsigned, "99.2.0", "Подделка", None)
        update.make_package(app, os.path.join(dl, "VedomyjVPN-0.1.0-update.zip"), "0.1.0", "старая", rel)
        found = update.find_files([dl])
        check([f["version"] for f in found] == ["99.2.0", "99.1.0"], f"в «Загрузках» — только новее этой: {found}")
        check(update.inspect_file(good, pub)["trusted"] and not update.inspect_file(unsigned, pub)["trusted"], "подпись")
        # программа с ключом автора: неподписанный файл (даже новее) пропускается, подписанный — ставится
        update.PUBLIC_KEY = pub
        update.download_dirs = lambda: [dl]
        e = make_engine(tmp)
        e.startup()
        f = e.update_file_scan()
        check(f and f["version"] == "99.1.0" and f["trusted"], f"найден подписанный файл, подделка пропущена: {f}")
        st = e.state()["app_update"]
        check(st["file"]["version"] == "99.1.0" and st["signed_builds"], "окно видит найденный файл")
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        ui.dispatch("app_update_file", {})
        wait_idle(e)
        info = e.settings.get("app_update_info") or {}
        staged = os.path.join(e.paths.data_dir, "update", "files")
        check(info.get("staged") and info.get("version") == "99.1.0" and info.get("signed")
              and os.path.isfile(os.path.join(staged, "pult", "hello133.txt"))
              and not os.path.exists(os.path.join(staged, "data")) and not os.path.exists(os.path.join(staged, "python")),
              f"обновление подготовлено, данные не тронуты: {info}")
        check(e.state()["app_update"]["file"] is None and e.update_file_scan() is None,
              "подготовленный файл больше не предлагается")
        try:
            e.update_from_file(unsigned)
            check(False, "неподписанный файл в сборке с ключом не ставится")
        except RuntimeError as exc:
            check("не подписан" in str(exc), f"подделка: {exc}")
        # путь из окна не принимается — только найденный файл или окно выбора Windows
        e.update_file = None
        ui.dispatch("app_update_file", {"path": unsigned})
        wait_idle(e)
        check(e.settings["app_update_info"]["version"] == "99.1.0", "путь из окна игнорируется")
        # сборка без ключа (своя, для проверки) — неподписанный файл ставится
        update.PUBLIC_KEY = {}
        check(update.stage_file(unsigned, e.paths.data_dir)["version"] == "99.2.0", "без ключа — файл без подписи ставится")
        try:
            update.stage_file(os.path.join(dl, "VedomyjVPN-0.1.0-update.zip"), e.paths.data_dir)
            check(False, "старая версия не ставится")
        except update.UpdateError:
            pass
        bad = os.path.join(dl, "bad.zip")
        with open(bad, "wb") as fh:
            fh.write(b"not a zip")
        try:
            update.inspect_file(bad, pub)
            check(False, "испорченный файл")
        except update.UpdateError:
            pass
        # пост для канала и ключ в сборку
        post = release_files.post_text(engmod.APP_VERSION, "1.30.0")
        check(engmod.APP_VERSION in post and f"Enigma-{engmod.APP_VERSION}-setup.exe" in post
              and f"Enigma-{engmod.APP_VERSION}-update.zip" in post, f"текст поста: {post[:120]}")
        src = os.path.join(tmp, "src")
        os.makedirs(os.path.join(src, "pult"))
        _sh.copy(os.path.join(APP_DIR, "pult", "update.py"), os.path.join(src, "pult", "update.py"))
        old_env = os.environ.get("RELEASE_KEY")
        os.environ["RELEASE_KEY"] = json.dumps(rel)
        try:
            check(release_files.inject_key(src), "ключ вписан")
        finally:
            if old_env is None:
                os.environ.pop("RELEASE_KEY", None)
            else:
                os.environ["RELEASE_KEY"] = old_env
        text = open(os.path.join(src, "pult", "update.py"), encoding="utf-8").read()
        check(f'PUBLIC_KEY: dict = {{"n": {rel["n"]}, "e": 65537}}' in text and '"d"' not in text.split("PUBLIC_KEY: dict")[1][:200],
              "в программу попадает только открытая часть ключа")
    finally:
        update.PUBLIC_KEY, update.download_dirs = old_key, old_dirs
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Настройки ядра меняются на лету: ускорение, свой маршрут, блок — без переподключения; порты и TUN — с ним")
def t_hot_apply():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_api = xray.api_command
    calls: list = []
    try:
        # план: только правила и выходы меняются на лету; входы, DNS, первый выход — только перезапуском
        base = {"inbounds": [{"tag": "socks"}], "dns": {"servers": ["1.1.1.1"]},
                "outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}],
                "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"outboundTag": "proxy"}]}}
        same = xray.hot_plan(base, json.loads(json.dumps(base)))
        check(same and same["same"], "ничего не поменялось")
        b2 = json.loads(json.dumps(base))
        b2["outbounds"].append({"tag": "warpaccel", "protocol": "wireguard"})
        b2["routing"]["rules"].insert(0, {"domain": ["domain:youtube.com"], "outboundTag": "warpaccel"})
        plan = xray.hot_plan(base, b2)
        check(plan and plan["add"][0]["tag"] == "warpaccel" and not plan["rm"] and len(plan["routing"]["rules"]) == 2,
              f"новый выход и правило: {plan}")
        b3 = json.loads(json.dumps(base))
        b3["dns"] = {"servers": ["8.8.8.8"]}
        check(xray.hot_plan(base, b3) is None, "DNS поменялся — перезапуск")
        b4 = json.loads(json.dumps(base))
        b4["outbounds"][0]["protocol"] = "trojan"
        check(xray.hot_plan(base, b4) is None, "основной выход поменялся — перезапуск")
        check(xray.is_bridge_outbound({"protocol": "socks", "tag": "mb1", "settings": {"servers": [{"address": "127.0.0.1"}]}})
              and not xray.is_bridge_outbound({"protocol": "socks", "tag": "byedpi", "settings": {"servers": [{"address": "127.0.0.1"}]}}),
              "мост sing-box узнаётся, ByeDPI — нет")

        def rec_api(paths, port, args, exe=None):
            body = ""
            if len(args) > 1 and os.path.isfile(args[-1]):
                body = open(args[-1], encoding="utf-8").read()
            calls.append((args[0], body))
            return True
        xray.api_command = rec_api
        e = make_engine(tmp)
        e.hot_apply_on = True
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        e.connect(e.best())
        starts = []
        real_start = e.proc.start

        def count_start(*a, **kw):
            starts.append(1)
            return real_start(*a, **kw)
        e.proc.start = count_start
        # свой маршрут «блок» для сайта — правило меняется на лету, ядро не перезапускается
        e.route_site("hot-apply-test.example", "block", main_domain=False)
        e.reconnect()
        rules = [c for c in calls if c[0] == "adrules"]
        check(not starts and rules and "hot-apply-test.example" in rules[-1][1] and '"-append"' not in rules[-1][1],
              f"правило на лету: запусков {len(starts)}, вызовы {[c[0] for c in calls]}")
        check(any("без переподключения" in m for m in list(e.logs)[-5:]), "в журнале видно")
        # повторно то же самое — в ядре нечего менять, вызовов нет
        n = len(calls)
        e.reconnect()
        check(len(calls) == n and not starts, "ничего не поменялось — ядро не трогаем")
        # смена порта — только перезапуском
        calls.clear()
        e.settings["http_port"] = int(e.settings["http_port"])  # то же значение — не считается
        e.settings["dns_encrypted"] = not e.settings.get("dns_encrypted")
        e.reconnect()
        check(starts, "DNS туннеля поменялся — ядро перезапущено")
        # ядро не приняло команду — переподключаемся по-старому
        starts.clear()
        xray.api_command = lambda *a, **kw: False
        e.route_site("hot-apply-test2.example", "block", main_domain=False)
        e.reconnect()
        check(starts and e.connected, "API не сработал — обычное переподключение")
    finally:
        xray.api_command = old_api
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("«Проверка всего»: все этапы проходят и пишут отчёт без ссылок и адресов, после себя всё выключают")
def t_live_check():
    sys.path.insert(0, APP_DIR)
    import live_check as lc
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_sites, old_yt, old_user, old_mx = list(lc.SITES), list(lc.YT), dict(lc.USER), list(lc.MATRIX_SITES)
    try:
        e = make_engine(tmp)
        e.tun_supported = False  # настоящий TUN и Zapret — только у человека
        e.dpi_supported = False
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.pick_byedpi = lambda: None
        lc.SITES[:] = [("Google", f"http://127.0.0.1:{WEB}/big"), ("YouTube", f"http://127.0.0.1:{WEB}/big")]
        lc.YT[:] = lc.SITES[1:]
        lc.MATRIX_SITES[:] = lc.SITES + [("Нет сайта", "http://127.0.0.1:1/")]
        lc.USER.update({"tun_enabled": False, "tun_engine": "auto", "mode": "vpn"})
        r = lc.Report(e._scrub_secrets, echo=False)
        lc.stage_install(r, e)
        pool = lc.stage_subs(r, e)
        check(len(pool) >= 2, f"рабочие серверы найдены: {len(pool)}")
        lc.stage_connect(r, e, pool, True)
        lc.stage_accel(r, e, pool, True)
        table = lc.stage_matrix(r, e, pool, True)
        lc.stage_switch(r, e, pool)
        lc.stage_awg(r, e)
        lc.stage_files(r, e)
        text = "\n".join(r.lines)
        check("Только порты: Google — открывается" in text and "Смена на" in text, f"этапы прошли: {r.counts}")
        check("обычный · порты · Всё через VPN" in table and (table["обычный · порты · Всё через VPN"].get("off") or (0, 0))[1] == 3,
              f"все сочетания: {table}")
        check("Таблица (открылось сайтов" in text and "Вывод: с «обычный · порты · Всё через VPN» не включилось: WARP" in text
              and "ничего не ломает" not in text, "в отчёте есть таблица сочетаний и честный вывод")
        check(not e.connected and e.dpi_mode == "", "после проверки всё выключено")
        secrets_ = [x.link for x in e.servers if x.link] + [x.address for x in e.servers if x.address]
        check(not any(sv and sv in text for sv in secrets_), "в отчёте нет ссылок и адресов серверов")
        check(lc.fetch("http://127.0.0.1:1/", None, timeout=2)[0] is False, "недоступный сайт — «не открывается»")
    finally:
        lc.SITES[:], lc.YT[:], lc.MATRIX_SITES[:] = old_sites, old_yt, old_mx
        lc.USER.clear()
        lc.USER.update(old_user)
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Файлы из Telegram ищутся в настоящих «Загрузках» Windows (D:, OneDrive) и в папках Telegram Desktop")
def t_download_dirs():
    from pult import update
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    old_kf, old_env = update.known_folder, {k: os.environ.get(k) for k in ("HOME", "USERPROFILE")}
    try:
        dl = os.path.join(tmp, "D", "Мои загрузки")        # «Загрузки» перенесены на другой диск
        docs = os.path.join(tmp, "OneDrive", "Документы")
        desk = os.path.join(tmp, "OneDrive", "Рабочий стол")
        for d in (dl, os.path.join(dl, "Telegram Desktop"), os.path.join(docs, "Telegram Desktop"), desk):
            os.makedirs(d)
        update.known_folder = lambda name: {"downloads": dl, "documents": docs, "desktop": desk}[name]
        os.environ["HOME"] = os.environ["USERPROFILE"] = os.path.join(tmp, "home")  # обычных папок нет
        got = update.download_dirs()
        want = [dl, os.path.join(dl, "Telegram Desktop"), os.path.join(docs, "Telegram Desktop"), desk]
        check(got == want, f"папки: {got}")
        update.known_folder = lambda name: dl  # одна и та же папка дважды — один раз
        check(update.download_dirs().count(dl) == 1, "без повторов")
        check(old_kf("downloads") == "" or os.name == "nt", "не Windows — пусто")
    finally:
        update.known_folder = old_kf
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(tmp, ignore_errors=True)


@case("Чужой zapret и GoodbyeDPI: найти, «!» с кнопкой «Остановить», помощник трогает только свой список; другой VPN — предупреждение")
def t_conflicts():
    import subprocess as _sp
    from pult import admin_helper, conflicts
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    old = (conflicts.processes, conflicts.services, conflicts.vpn_adapters)
    e = None
    try:
        bin_dir = os.path.join(tmp, "bin")
        procs = [{"name": "winws.exe", "pid": 11, "path": os.path.join(bin_dir, "zapret", "bin", "winws.exe")},  # свой
                 {"name": "goodbyedpi.exe", "pid": 12, "path": os.path.join(tmp, "GoodbyeDPI", "goodbyedpi.exe")},
                 {"name": "happ.exe", "pid": 13, "path": os.path.join(tmp, "Happ", "Happ.exe")}]
        conflicts.processes = lambda names: [p for p in procs if p["name"] in names]
        conflicts.services = lambda names: ["zapret"]
        conflicts.vpn_adapters = lambda own_name="VedomyjVPN": ["Wintun Userspace Tunnel"]
        r = conflicts.scan([bin_dir])
        check(r["dpi"] == ["GoodbyeDPI", "zapret"] and r["dpi_pids"] == [12] and r["vpn"] == ["Happ"],
              f"свой winws не считается чужим: {r}")
        # 1.35.1: свой winws идёт с правами администратора — его путь обычной программе не виден
        procs[0]["path"] = ""
        conflicts.services = lambda names: []
        check(conflicts.scan([bin_dir], [11])["dpi"] == ["GoodbyeDPI"], "свой winws без пути (номер от помощника) — не чужой")
        check(conflicts.scan([bin_dir], [], True)["dpi"] == ["GoodbyeDPI"], "свой zapret работает, номер неизвестен — не чужой")
        check(conflicts.scan([bin_dir])["dpi"] == ["GoodbyeDPI", "zapret"], "winws без пути, а свой не работает — чужой")
        procs[0]["path"] = os.path.join(bin_dir, "zapret", "bin", "winws.exe")
        conflicts.services = lambda names: ["zapret"]
        e = make_engine(tmp)
        e.conflicts_on = True
        e.conflicts_check(force=True)
        probs = {p["key"]: p for p in e.problems_list()}
        check(probs.get("foreign_dpi", {}).get("action", {}).get("act") == "conflicts_stop", f"«!» с кнопкой: {probs.get('foreign_dpi')}")
        check("Happ" in probs.get("other_vpn", {}).get("title", ""), "другой VPN назван")
        calls = []

        def fake_run(kind, args, timeout=40.0):
            calls.append((kind, list(args)))
            procs.pop(1)
            return {"ok": True, "stopped": ["zapret"], "killed": ["goodbyedpi.exe"]}
        e.admin.run = fake_run
        conflicts.services = lambda names: []
        conflicts.vpn_adapters = lambda own_name="VedomyjVPN": []
        e.conflicts_stop()
        keys = {p["key"] for p in e.problems_list()}
        check(calls == [("stop_foreign_dpi", [])] and "foreign_dpi" not in keys and "other_vpn" not in keys,
              f"остановлено и «!» ушли: {calls} {keys}")
        check("conflicts_stop" in e.PROBLEM_ACTIONS, "кнопка разрешена")
        # 1.36.3: Zapret программы включён — чужой останавливается сам (не чаще раза в 10 минут), без кнопки
        stopped = {"n": 0}
        svc = ["zapret"]
        conflicts.services = lambda names: list(svc)

        def auto_run(kind, args, timeout=40.0):
            stopped["n"] += 1
            svc.clear()
            return {"ok": True, "stopped": ["zapret"], "killed": []}
        e.admin.run = auto_run
        e.dpi_supported, e.settings["zapret_enabled"] = True, True
        real_main = e.dpi_main
        e.dpi_main = lambda: "zapret"
        e._foreign_stop_at = 0.0
        res = e.conflicts_check(force=True)
        check(stopped["n"] == 1 and not res["dpi"] and "foreign_dpi" not in {p["key"] for p in e.problems_list()},
              f"чужой zapret не остановлен сам: {stopped} {res['dpi']}")
        svc.append("zapret")
        res = e.conflicts_check(force=True)
        check(stopped["n"] == 1 and res["dpi"], "чужой обход вернулся — второй раз сразу не останавливаем (не бьёмся)")
        e._foreign_stop_at = 0.0
        e.settings["foreign_dpi_auto"] = False
        e.conflicts_check(force=True)
        check(stopped["n"] == 1, "выключено — сам не останавливает")
        e.dpi_main, e.dpi_supported = real_main, False
        # помощник: команда без параметров; свои winws не трогаются, чужие — да
        h = admin_helper.Helper("t", {"xray": os.path.join(bin_dir, "xray.exe")}, 0, tmp)
        check(h._check_run("stop_foreign_dpi", []) == "" and h._check_run("stop_foreign_dpi", ["x"]) != "",
              "помощник не принимает параметров")
        h.list_processes = lambda: [(21, os.path.join(bin_dir, "zapret", "bin", "winws.exe")),
                                    (22, os.path.join(tmp, "zapret-discord-youtube", "bin", "winws.exe")),
                                    (23, os.path.join(tmp, "notepad.exe"))]
        killed = []
        h.kill_pid = lambda pid: killed.append(pid) or True
        execs = []
        h._exec = lambda cmd, timeout: execs.append(cmd) or _sp.CompletedProcess(cmd, 1060)  # служб нет
        res = h.run("stop_foreign_dpi", [])
        check(res["ok"] and killed == [22], f"закрыт только чужой winws: {killed}")
        check(all(c[:2] == ["sc", "stop"] for c in execs) and {c[2] for c in execs} == set(admin_helper.FOREIGN_DPI_SERVICES),
              f"службы — только из списка: {execs}")
    finally:
        conflicts.processes, conflicts.services, conflicts.vpn_adapters = old
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Антивирус удалил файлы Zapret или ByeDPI: «!» с инструкцией и «Скачать заново», после скачивания — снова работает")
def t_av_deleted():
    from pult import dpi as dpimod
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_dl = dpimod.download_zapret
    try:
        e = make_engine(tmp)
        e.dpi_supported = True
        p = e.dpi_paths
        os.makedirs(os.path.join(p.zapret_dir, "bin"))
        files = {"bin/winws.exe": "x", "bin/windivert.dll": "x", "bin/windivert64.sys": "x"}
        for rel, body in files.items():
            with open(os.path.join(p.zapret_dir, *rel.split("/")), "w") as f:
                f.write(body)
        dpimod._save_verified(p, {rel: "0" * 64 for rel in files})
        check(dpimod.missing_files(p, "zapret") == [] and e.dpi_files_check() == [], "всё на месте — «!» нет")
        os.remove(os.path.join(p.zapret_dir, "bin", "windivert64.sys"))
        check(dpimod.missing_files(p, "zapret") == ["bin/windivert64.sys"], "пропавший файл найден")
        e.dpi_files_check()
        prob = next((x for x in e.problems_list() if x["key"] == "av_deleted"), {})
        check("Антивирус" in prob.get("title", "") and prob.get("action", {}).get("act") == "dpi_redownload"
              and "windivert64.sys" in prob.get("detail", "") and "Исключения" in prob.get("fix", ""), f"«!»: {prob}")
        check(dpimod.looks_quarantined("[WinError 225] Операция не была успешно завершена, так как файл содержит вирус")
              and not dpimod.looks_quarantined("порт занят"), "ошибка 225 — это антивирус")

        def fake_download(paths, proxy_port=None, release=None):
            with open(os.path.join(paths.zapret_dir, "bin", "windivert64.sys"), "w") as f:
                f.write("x")
            return "9.9"
        dpimod.download_zapret = fake_download
        e._fetch_any = lambda func, title: func(None)
        e.settings["dpi_main"] = "off"
        check(e.dpi_redownload() == "Zapret" and not any(x["key"] == "av_deleted" for x in e.problems_list()),
              "скачано заново — «!» ушёл")
        # ByeDPI: папка со сборкой есть, а программы нет
        os.makedirs(p.byedpi_dir)
        with open(os.path.join(p.byedpi_dir, "version.txt"), "w") as f:
            f.write("1")
        check(dpimod.missing_files(p, "byedpi") == [os.path.basename(p.ciadpi)], "ByeDPI: пропал ciadpi")
    finally:
        dpimod.download_zapret = old_dl
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Окно не сжимается меньше 440 × 520 (с учётом масштаба Windows), большое окно не трогается")
def t_winsize():
    from pult import winsize
    check(winsize.needed(1180, 760, 1.0) is None, "большое окно не трогается")
    check(winsize.needed(210, 470, 1.0) == (440, 520), "узкое и низкое — до наименьшего")
    check(winsize.needed(300, 900, 1.5) == (660, 900), "масштаб 150 %: ширина в пикселях экрана, высота своя")
    check(winsize.needed(440, 520, 1.0) is None, "ровно наименьшее — не трогаем")
    # 1.35.1: упор прямо при перетаскивании края — окно не становится меньше и не уезжает
    prev = (100, 100, 1280, 860)
    check(winsize.clamp_rect((100, 100, 1280, 860), None, 1.0) is None, "обычный размер — не трогаем")
    check(winsize.clamp_rect((900, 100, 1280, 860), prev, 1.0) == (840, 100, 440, 760), "левый край упирается, правый на месте")
    check(winsize.clamp_rect((100, 100, 400, 860), prev, 1.0) == (100, 100, 440, 760), "правый край упирается")
    check(winsize.clamp_rect((100, 500, 1280, 860), prev, 1.0) == (100, 340, 1180, 520), "верхний край упирается, нижний на месте")
    check(winsize.clamp_rect((100, 100, 400, 300), prev, 1.5) == (100, 100, 660, 780), "масштаб 150 %")
    check(winsize.small_screen((0, 0, 1366, 728), 1.0) and not winsize.small_screen((0, 0, 1920, 1040), 1.0)
          and winsize.small_screen((0, 0, 1920, 1040), 1.5), "маленький экран (и большой при масштабе 150 %) — компактный вид")
    m = winsize.MinSize()
    started = m.start()
    m.stop()
    check(started == (os.name == "nt"), "следит только в Windows")
    # 1.34.3: компактный вид — узкое высокое окно с прежним левым верхним углом, целиком на экране
    work = (0, 0, 1920, 1040)
    check(winsize.target_rect("compact", (300, 100, 1180, 760), work, 1.0, None) == (300, 100, 470, 860),
          "компактный: 470 × 860, угол на месте")
    check(winsize.target_rect("compact", (1800, 600, 1180, 760), work, 1.0, None) == (1450, 180, 470, 860),
          "у края экрана — сдвигается, чтобы влезть")
    check(winsize.target_rect("compact", (0, 0, 1180, 760), (0, 0, 1366, 728), 1.0, None)[3] == 728,
          "низкий экран — по высоте рабочей области")
    check(winsize.target_rect("full", (300, 100, 470, 860), work, 1.0, (1300, 800)) == (300, 100, 1300, 800),
          "широкий: прежний размер")
    check(winsize.target_rect("full", (300, 100, 470, 860), work, 1.5, None) == (150, 0, 1770, 1040),
          "широкий по умолчанию с масштабом 150 % — не больше экрана")
    check(not winsize.MinSize().request("huge"), "неизвестный вид не принимается")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        check(e.state()["window_ctl"] is False, "окно без управления размером — кнопки нет")
        try:
            ui.dispatch("window_size", {"mode": "compact"})
            check(False, "без управления размером — понятная ошибка")
        except Exception as exc:
            check("только в программе для Windows" in str(exc), f"ошибка: {exc}")
        asked = []

        class Sizer:
            def request(self, mode):
                asked.append(mode)
                return True
        e.window_sizer = Sizer()
        ui.dispatch("window_size", {"mode": "compact"})
        check(asked == ["compact"] and e.state()["window_ctl"], "кнопка просит компактный вид")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Списки сайтов файлом из Telegram: подпись, суммы, «Загрузки», установка, подделка и «бомба» не ставятся")
def t_geo_file():
    import zipfile as _zf
    from pult import geofile, update
    if not os.path.isfile(os.path.join(APP_DIR, "build", "release_keys.py")):
        return  # 1.39.3: установленная программа — папки сборки нет, проверять нечего (проверяется при выпуске)
    sys.path.insert(0, os.path.join(APP_DIR, "build"))
    import release_files
    import release_keys
    rel = release_keys.generate(1024)
    pub = {"n": int(rel["n"]), "e": int(rel["e"])}
    old_key, old_dirs = dict(update.PUBLIC_KEY), update.download_dirs
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        src = os.path.join(tmp, "geo")
        os.makedirs(src)
        for name, fill in (("geosite.dat", b"S"), ("geoip.dat", b"I")):
            with open(os.path.join(src, name), "wb") as f:
                f.write(fill * 20_000 + name.encode())
        dl = os.path.join(tmp, "Downloads")
        os.makedirs(dl)
        good = os.path.join(dl, "Enigma-lists-2099-01-05 (1).zip")
        geofile.make_package(src, good, "2099-01-05", "runetfreedom test", rel)
        fake = os.path.join(dl, "Enigma-lists-2099-02-01.zip")
        geofile.make_package(src, fake, "2099-02-01", "чужой", None)
        old = os.path.join(dl, "Enigma-lists-2001-01-01.zip")
        geofile.make_package(src, old, "2001-01-01", "старый", rel)
        check(geofile.is_lists_file(good) and not geofile.is_lists_file(os.path.join(tmp, "nope.zip")), "файл списков узнаётся по содержимому")
        info = geofile.inspect(good, pub)
        check(info["trusted"] and info["date"] == "2099-01-05" and not geofile.inspect(fake, pub)["trusted"], f"подпись: {info}")
        # подменённый список внутри (размер тот же) — контрольная сумма не сходится
        bad = os.path.join(dl, "bad.zip")
        with _zf.ZipFile(good) as zi, _zf.ZipFile(bad, "w") as zo:
            for n in zi.namelist():
                data = zi.read(n)
                zo.writestr(n, data if n != "geoip.dat" else b"X" * len(data))
        for path, word in ((bad, "контрольная сумма"),):
            try:
                geofile.inspect(path, pub)
                check(False, "испорченный файл списков не должен проходить")
            except geofile.ListsError as exc:
                check(word in str(exc), f"испорченный: {exc}")
        # «бомба»: в описании маленький размер, а внутри — огромный файл
        bomb = os.path.join(dl, "bomb.zip")
        with _zf.ZipFile(good) as zi, _zf.ZipFile(bomb, "w", _zf.ZIP_DEFLATED) as zo:
            zo.writestr("lists.json", zi.read("lists.json"))
            zo.writestr("geosite.dat", b"\0" * (geofile.MAX_FILE + 1))
            zo.writestr("geoip.dat", zi.read("geoip.dat"))
        try:
            geofile.inspect(bomb, pub)
            check(False, "«бомба» не должна проходить")
        except geofile.ListsError:
            pass
        # программа с ключом автора: в «Загрузках» находится подписанный и новее стоящих, подделка пропускается
        update.PUBLIC_KEY = pub
        update.download_dirs = lambda: [dl]
        e = make_engine(tmp)
        e.startup()
        f = e.geo_file_scan()
        check(f and f["date"] == "2099-01-05" and f["trusted"], f"найден подписанный файл, подделка и старый пропущены: {f}")
        check(e.state()["app_update"]["geo_file"]["date"] == "2099-01-05", "окно видит файл списков")
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        ui.dispatch("geo_file", {"path": fake})  # путь из окна не принимается — ставится найденный
        wait_idle(e)
        site = open(os.path.join(e.paths.bin_dir, "geosite.dat"), "rb").read()
        check(site.endswith(b"geosite.dat") and len(site) == 20_011, "списки поставлены")
        mark = open(os.path.join(e.paths.bin_dir, engmod.xray.GEO_MARK), encoding="utf-8").read()
        check("Enigma-lists-2099-01-05" in mark and e.paths.geo_ready(), f"отметка об источнике: {mark!r}")
        check(e.geo_file is None and e.geo_file_scan() is None, "поставленный файл больше не предлагается (свежее нет)")
        try:
            e.geo_from_file(fake)
            check(False, "неподписанный файл в сборке с ключом не ставится")
        except RuntimeError as exc:
            check("не подписан" in str(exc), f"подделка: {exc}")
        # выбранный в окне Windows файл списков (общая кнопка «Выбрать файл») уходит в установку списков
        e._pick_update_file = lambda: good
        check(e.update_from_file("pick")["date"] == "2099-01-05", "«Выбрать файл» узнаёт файл списков")
        # сборка файла для канала и текст поста
        out = os.path.join(tmp, "out")
        made = release_files.make_lists(src, out, "runetfreedom test")
        check(os.path.basename(made).startswith("Enigma-lists-") and geofile.inspect(made, {})["date"],
              f"файл для канала: {os.path.basename(made)}")
        post = open(os.path.join(out, "lists-post.txt"), encoding="utf-8").read()
        check("Enigma-lists-" in post and "«Обновления»" in post, f"пост: {post[:80]}")
    finally:
        update.PUBLIC_KEY, update.download_dirs = old_key, old_dirs
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Переезд сервера (1.38.3): копия ключей хранится зашифрованной, новый сервер — с теми же ключами, меняется адрес")
def t_vps_move():
    import base64 as _b64
    import gzip as _gz
    from pult import secure
    owner, friend = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab", "4f1c2a9e-1b2c-4d5e-8f90-1234567890ab"
    priv = "Bq3x-" * 8 + "Zk9"
    cfg = {"inbounds": [
        {"tag": "reality", "listen": "::", "settings": {"clients": [{"id": owner, "flow": "xtls-rprx-vision"},
                                                                   {"id": friend, "flow": "xtls-rprx-vision"}]},
         "streamSettings": {"realitySettings": {"privateKey": priv, "shortIds": ["ab12"], "serverNames": [vps.SNI]}}},
        {"tag": "xhttp", "settings": {"clients": [{"id": owner}, {"id": friend}]},
         "streamSettings": {"xhttpSettings": {"path": "/cd34ef"}}}]}
    blob = _b64.b64encode(_gz.compress(json.dumps(cfg).encode())).decode()
    check(vps.parse_backup(blob)["inbounds"][0]["tag"] == "reality", "копия разбирается")
    for junk in ("zzz", _b64.b64encode(b"not gzip").decode(),
                 _b64.b64encode(_gz.compress(b'{"inbounds": []}')).decode()):
        try:
            vps.parse_backup(junk)
            check(False, "мусорная копия должна отклоняться")
        except vps.VpsError:
            pass
    body = vps.script(vps.preset_from_backup(cfg))
    check(f'UUID="{owner}"' in body and f'PRIV="{priv}"' in body and body.count(friend) == 2
          and "$XRAY uuid" not in body and "x25519)" not in body, "скрипт переезда ставит прежние ключи и друзей")
    old_backend = secure.BACKEND
    secure.BACKEND = (lambda b: b"ENC" + b[::-1], lambda b: b[3:][::-1] if b[:3] == b"ENC" else b"")
    res = f"{owner}|" + "A" * 43 + "|ab12|cd34ef"
    with tempfile.TemporaryDirectory() as tmp:
        e = make_engine(tmp)
        try:
            mine = vps.make_links("198.51.100.4", res + "|2001:4860:4860::8888", "Home")
            other = "vless://" + owner + "@198.51.100.4:40123?type=tcp&security=none#proto"
            e.add_servers("\n".join(mine + [other]))
            fl = vps.make_links("198.51.100.4", f"{friend}|" + "A" * 43 + "|ab12|cd34ef", "Home · Friend")
            h = {"id": "mv1", "host": "198.51.100.4", "port": 22, "user": "root", "name": "Home", "ip6": "2001:4860:4860::8888",
                 "friends": [{"id": friend, "name": "Friend", "links": fl}], "proto": {"port": 40123}, "icmp": {"ts": 1}}
            e.settings["vps_hosts"] = [h]
            e._vps_last_backup = blob
            check(e._vps_store_backup(h), "копия сохранена")
            raw = open(e._vps_backup_path(h), "rb").read()
            check(raw.startswith(b"ENC") and priv.encode() not in raw, "копия на диске зашифрована")
            check(e.vps_view()[0]["can_move"], "в окне есть «Переехать»")
            seen = {}

            def fake_run(target, body, what, timeout=300.0):
                seen["host"], seen["body"] = target["host"], body
                e._vps_last_backup = blob
                return res + "|2001:4860:4860::8844"
            e._vps_run = fake_run
            new = e.vps_move("mv1", "203.0.113.50", 22, "root")
            check(seen["host"] == "203.0.113.50" and f'PRIV="{priv}"' in seen["body"], "ставится на новый адрес с прежним ключом")
            links_now = [x.link for x in e.servers]
            check(not any("198.51.100.4" in x or "2001:4860:4860::8888" in x for x in links_now),
                  f"ссылок на прежний адрес не осталось: {links_now}")
            check(len(new) == 4 and sum("@203.0.113.50:" in x for x in new) == 2
                  and sum("[2001:4860:4860::8844]" in x for x in new) == 2, f"новые ссылки (и IPv6): {new}")
            check(all(owner in x for x in new), "ключ владельца прежний")
            fr = e.settings["vps_hosts"][0]["friends"][0]["links"]
            check(all(friend in x and ("@203.0.113.50:" in x or "@[2001:4860:4860::8844]:" in x) for x in fr)
                  and len(fr) == 4, f"у друга — новый адрес: {fr}")
            hh = e.settings["vps_hosts"][0]
            check(hh["host"] == "203.0.113.50" and "proto" not in hh and "icmp" not in hh
                  and hh["ip6"] == "2001:4860:4860::8844", "прочие службы — заново, адрес сменён")
            try:
                e.vps_move("mv1", "203.0.113.50", 22, "root")
                check(False, "переезд на тот же адрес отклоняется")
            except RuntimeError:
                pass
            e.vps_forget("mv1")
            check(not os.path.exists(os.path.join(tmp, "data", "vps-mv1.backup"))
                  and not any(n.endswith(".backup") for n in os.listdir(e.paths.data_dir)), "забыть сервер — удалить копию")
        finally:
            secure.BACKEND = old_backend
            e.shutdown()


@case("1.38.5 Свой сервер: выход через WARP — сайты видят Cloudflare; сервер проверяет WARP до смены конфига, откат")
def t_vps_warp_exit():
    import subprocess as _sp
    for on in (True, False):
        body = vps.warp_exit_script(on)
        check(not re.search("[А-яЁё]", body) and not re.search(r"__[A-Z]+__", body), "скрипт без кириллицы и заготовок")
        check(f'ACTION="{"on" if on else "off"}"' in body and vps.WARP_TAG in body, "действие и метка выхода")
        py = body.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        compile(py, "warp-exit", "exec")
        check(_sp.run(["bash", "-n"], input=body, text=True, capture_output=True).returncode == 0
              if shutil.which("bash") and os.name != "nt" else True, "скрипт — правильный bash")
    body = vps.warp_exit_script(True)
    check("warp=(on|plus)" in body and "$CFG.bak-warp" in body and "run -test" in body and "0o600" in body,
          "WARP проверяется отдельным Xray до смены конфига; новый конфиг проверяется; при сбое — прежний; ключ 600")
    check(vps.parse_warp_exit("on|104.28.1.2") == (True, "104.28.1.2") and vps.parse_warp_exit("off|") == (False, "")
          and vps.parse_warp_exit("on|<x>") == (True, ""), "ответ сервера разбирается")
    try:
        vps.parse_warp_exit("weird")
        check(False, "непонятный ответ должен отклоняться")
    except vps.VpsError:
        pass
    check(all(k in vps.ERRORS for k in ("warpreg", "warptest", "warpapply")) and "warp" in vps.STEPS, "понятные ошибки и шаги")
    # логика правки конфига на сервере: выход добавляется последним правилом, повтор не дублирует, off убирает
    py = body.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    ns: dict = {}
    exec(py.split("def register():", 1)[0].replace("action, cfg_path, acc_path, xray = sys.argv[1:5]", ""), ns)
    cfg = {"outbounds": [{"tag": "direct", "protocol": "freedom"}],
           "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]}}
    acc = {"private_key": "k", "peer": "p", "v4": "172.16.0.2", "v6": "2606:4700::1"}
    for _ in range(2):
        ns["drop"](cfg)
        cfg["outbounds"].append(ns["outbound"](acc))
        cfg["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": vps.WARP_TAG})
    tags = [o["tag"] for o in cfg["outbounds"]]
    check(tags == ["direct", vps.WARP_TAG] and cfg["routing"]["rules"][0]["outboundTag"] == "block"
          and cfg["routing"]["rules"][-1]["outboundTag"] == vps.WARP_TAG and len(cfg["routing"]["rules"]) == 2,
          f"выход WARP один, частные адреса по-прежнему закрыты: {cfg}")
    ob = cfg["outbounds"][1]["settings"]
    check(ob["address"] == ["172.16.0.2/32", "2606:4700::1/128"] and ob["noKernelTun"], "адреса WARP и стек без TUN")
    ns["drop"](cfg)
    check([o["tag"] for o in cfg["outbounds"]] == ["direct"] and len(cfg["routing"]["rules"]) == 1, "«напрямую» убирает выход")
    with tempfile.TemporaryDirectory() as tmp:
        e = make_engine(tmp)
        try:
            h = {"id": "w1", "host": "198.51.100.4", "port": 22, "user": "root", "name": "Home"}
            br = {"id": "w2", "host": "198.51.100.9", "port": 22, "user": "root", "name": "Bridge", "bridge_of": "w1"}
            e.settings["vps_hosts"] = [h, br]
            seen = []

            def fake_run(target, body, what, timeout=300.0):
                seen.append(body)
                return "on|104.28.1.2" if 'ACTION="on"' in body else "off|"
            e._vps_run = fake_run
            e.vps_warp_exit("w1", True)
            check(e.vps_view()[0]["warp_exit"] and 'ACTION="on"' in seen[-1], "включён — видно в окне")
            check(not any("104.28.1.2" in ln for ln in e.logs), "адрес выхода не попадает в журнал")
            e.vps_warp_exit("w1", False)
            check(not e.vps_view()[0]["warp_exit"], "выключен")
            try:
                e.vps_warp_exit("w2", True)
                check(False, "у моста WARP не включается")
            except RuntimeError:
                pass
            check("warp_exit" in e.VPS_MOVE_DROP, "после переезда WARP включается заново")
        finally:
            e.shutdown()


@case("1.39 Отладка: цепочка «где обрыв», случай Twingate (DNS забран), безопасный режим и режим совместимости")
def t_debug_chain():
    from pult import conflicts, debugchain, sysproxy
    saved = {n: getattr(debugchain, n) for n in ("resolve_system", "_get", "dns_servers", "nrpt_rules", "dns_takers", "_tcp")}
    saved_lan, saved_ours = netutil.lan_ip, sysproxy.is_ours
    with tempfile.TemporaryDirectory() as tmp:
        e = make_engine(tmp)
        try:
            e.conflicts_check = lambda force=False: {"vpn": [], "dpi": [], "adapters": []}
            netutil.lan_ip = lambda: "192.168.1.5"
            sysproxy.is_ours = lambda port: True
            debugchain._tcp = lambda h, p, timeout=6.0: (True, 10)
            debugchain.nrpt_rules = lambda: 0
            debugchain.dns_takers = lambda: []
            debugchain.dns_servers = lambda: []
            # всё хорошо (VPN выключен)
            debugchain.resolve_system = lambda h, timeout=6.0: (True, "")
            debugchain._get = lambda url, port, timeout=8.0: (True, "")
            r = e.debug_run()
            check(not r["broken"] and r["items"][0]["state"] == "ok", f"всё в порядке: {r['verdict']}")
            # 1.39.3: как в России — 1.1.1.1, Google и DNS Google закрыты, Яндекс и ВК открываются: интернет есть
            debugchain._get = lambda url, port, timeout=8.0: ("1.1.1.1" not in url and "gstatic" not in url, "нет ответа")
            debugchain._tcp = lambda h, p, timeout=6.0: (h != "8.8.8.8", 10)
            debugchain.resolve_system = lambda h, timeout=6.0: (h == "ya.ru", "" if h == "ya.ru" else "нет ответа")
            r = e.debug_run()
            direct = next(x for x in r["items"] if x["step"] == "direct")
            dns = next(x for x in r["items"] if x["step"] == "dns")
            check(direct["state"] == "ok" and "ya.ru" in direct["detail"] and dns["state"] == "ok"
                  and "www.gstatic.com" in dns["detail"], f"закрыты 1.1.1.1 и Google — интернет и DNS всё равно есть: {direct} {dns}")
            debugchain._tcp = lambda h, p, timeout=6.0: (True, 10)
            # интернет по адресу есть, по имени нет — обрыв на DNS
            debugchain.resolve_system = lambda h, timeout=6.0: (False, "нет ответа")
            debugchain._get = lambda url, port, timeout=8.0: (url == debugchain.PROBE_IP, "" if url == debugchain.PROBE_IP else "DNS")
            r = e.debug_run()
            check(r["broken"] == "direct" and any(x["step"] == "dns" and x["state"] == "error" for x in r["items"])
                  and r["action"] == "", f"по адресу да, по имени нет — DNS: {r}")
            # случай Twingate: TUN, Twingate запущен, DNS не отвечает — подсказка «режим совместимости»
            e.tun_active = "singbox"
            e.connected = True
            debugchain.dns_takers = lambda: ["Twingate"]
            debugchain.dns_servers = lambda: [{"alias": "Twingate", "servers": ["100.95.0.251"]}]
            e._direct_http = lambda: 20999
            r = e.debug_run()
            dns = next(x for x in r["items"] if x["step"] == "dns")
            check(dns["state"] == "error" and "Twingate" in dns["title"] and dns["action"] == "compat_on",
                  f"Twingate забрал DNS — режим совместимости: {dns}")
            check(debugchain.foreign_dns([{"alias": "Twingate", "servers": ["100.95.0.251"]},
                                          {"alias": "Ethernet", "servers": ["192.168.1.1"]},
                                          {"alias": "VedomyjVPN", "servers": ["100.100.100.100"]}]) == ["Twingate"],
                  "DNS из 100.64.0.0/10 у чужого адаптера замечается, свой — нет")
            rep = debugchain.report(r)
            check("FAIL" in rep and "100.95" not in rep, "итог без адресов")
            check("twingate.exe" in conflicts.VPN_EXES and "tailscaled.exe" in conflicts.VPN_EXES, "Twingate и Tailscale — «другой VPN»")
            e.tun_active = ""
            e.connected = False
            # безопасный режим: поверх настроек, выход возвращает; сохранённые настройки не меняются
            e.settings["tun_enabled"] = True
            e.settings["failover"] = True
            e.rescue_on()
            check(e.rescue and e.settings.get("tun_enabled") is False and e.settings.get("failover") is False
                  and e.state()["rescue"], "безопасный режим: без TUN и запасного сервера")
            e.save()
            on_disk = json.load(open(os.path.join(tmp, "data", "settings.json"), encoding="utf-8")) \
                if os.path.exists(os.path.join(tmp, "data", "settings.json")) else {}
            check(on_disk.get("tun_enabled", True) is True, "на диск безопасный режим не пишется")
            e.rescue_off()
            check(not e.rescue and e.settings.get("tun_enabled") is True and e.settings.get("failover") is True,
                  "выход возвращает настройки")
            # режим совместимости: в TUN защита от утечек не закрывает DNS, программы вроде Twingate — мимо туннеля
            e.settings["tun_compat"] = True
            direct, _block = e._tun_apps()
            check("twingate" in direct and "tailscaled" in direct, f"их программы мимо туннеля: {direct}")
            try:
                e.debug_action("rm -rf")
                check(False, "неизвестное действие отклоняется")
            except RuntimeError:
                pass
        finally:
            for n, f in saved.items():
                setattr(debugchain, n, f)
            netutil.lan_ip, sysproxy.is_ours = saved_lan, saved_ours
            e.shutdown()


@case("1.39.2 «Вернуть подключения»: основные подключения своего сервера заново по его ключам")
def t_vps_relink():
    import base64 as b64
    from pult import secure
    import gzip as gz
    from pult import warp
    priv_raw, _ = warp.keypair()
    priv = b64.urlsafe_b64encode(b64.b64decode(priv_raw)).decode().rstrip("=")
    uid = "a3482e88-686a-4ad3-9b7a-5d6a2c4f7a01"
    cfg = {"inbounds": [
        {"tag": "reality", "settings": {"clients": [{"id": uid}]},
         "streamSettings": {"realitySettings": {"privateKey": priv, "shortIds": ["ab12"], "serverNames": ["www.microsoft.com"]}}},
        {"tag": "xhttp", "streamSettings": {"xhttpSettings": {"path": "/cd34ef56"}}}]}
    blob = b64.b64encode(gz.compress(json.dumps(cfg).encode())).decode()
    pub = vps.reality_public(priv)
    check(pub == b64.urlsafe_b64encode(b64.b64decode(warp.public_of(priv_raw))).decode().rstrip("="), "открытый ключ из закрытого")
    old_backend = secure.BACKEND
    secure.BACKEND = (lambda b: b, lambda b: b)
    with tempfile.TemporaryDirectory() as tmp:
        e = make_engine(tmp)
        try:
            h = {"id": "r1", "host": "198.51.100.7", "port": 22, "user": "root", "name": "My", "status": "ok"}
            e.settings["vps_hosts"] = [h]
            e.settings["manual_links"] = []
            e._vps_run = lambda target, body, what, timeout=300.0: blob
            check(e.vps_view()[0]["links_missing"], "окно видит, что основных подключений нет")
            n = e.vps_relink("r1")
            mine = [s for s in e.servers if s.sub_id == "manual"]
            check(n == 2 and any(f"pbk={pub}" in s.link and ":443?" in s.link for s in mine)
                  and any("type=xhttp" in s.link and "cd34ef56" in s.link for s in mine), f"Reality и XHTTP вернулись: {n}")
            check(not e.vps_view()[0]["links_missing"], "больше не пропали")
            check(e.vps_relink("r1") == 0, "повтор ничего не дублирует")
            check(not any(priv in ln for ln in e.logs), "закрытый ключ не попадает в журнал")
        finally:
            secure.BACKEND = old_backend
            e.shutdown()


@case("Проверка как на телефоне (1.39.3): адрес инструментов Android из каталога Google, выбор APK из «Загрузок»")
def t_phone_check():
    import importlib.util
    spec = importlib.util.spec_from_file_location("phone_check", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "phone_check.py"))
    pc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pc)
    xml = ('<?xml version="1.0"?><r:sdk-repository xmlns:r="http://schemas.android.com/sdk/android/repo/repository2/03">'
           '<remotePackage path="cmdline-tools;12.0"><archives><archive><complete><checksum type="sha1">o</checksum>'
           '<url>old.zip</url></complete><host-os>windows</host-os></archive></archives></remotePackage>'
           '<remotePackage path="cmdline-tools;latest"><archives><archive><complete><checksum type="sha1">a</checksum>'
           '<url>commandlinetools-linux-1_latest.zip</url></complete><host-os>linux</host-os></archive><archive><complete>'
           '<checksum type="sha1">b</checksum><url>commandlinetools-win-1_latest.zip</url></complete><host-os>windows'
           '</host-os></archive></archives></remotePackage></r:sdk-repository>')
    check(pc.cmdline_tools_url(xml) == ("https://dl.google.com/android/repository/commandlinetools-win-1_latest.zip", "b"),
          "свежие инструменты для Windows и их контрольная сумма")
    with tempfile.TemporaryDirectory() as d:
        for n in ("Enigma-1.39.2.apk", "Enigma-1.39.3-arm64.apk", "readme.apk"):
            with open(os.path.join(d, n), "w") as f:
                f.write("x")
        check(os.path.basename(pc.pick_apk(d)) == "Enigma-1.39.2.apk", "для эмулятора — общий APK, не arm64")


@case("Скорость выгрузки (1.39.3): отправка на сервер замера, Мбит/с, ошибка — понятная")
def t_upload_test():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            left = n
            while left > 0:
                left -= len(self.rfile.read(min(left, 65536)))
            got.append(n)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = netutil.upload_test(None, [f"http://127.0.0.1:{srv.server_port}/__up"], seconds=0.5)
        check(r["ok"] and r["mbps"] > 0 and len(got) == 2 and got[0] == 256 * 1024 and got[1] >= 512 * 1024,
              f"проба, затем отправка по скорости: {r}, {got}")
        bad = netutil.upload_test(None, ["http://127.0.0.1:1/__up"], seconds=0.5)
        check(not bad["ok"] and bad["error"], "сервер замера не отвечает — ошибка, а не 0")
    finally:
        srv.shutdown()


@case("Подписка своего сервера (1.39.3): короткая ссылка, у друга только его ключ, списки обновляются сами")
def t_vps_sub():
    import base64 as b64
    import re as _re
    from pult import secure
    sc = vps.sub_script("203.0.113.9", {"AbCdEfGh23456789": ["vless://a@203.0.113.9:443#x"]}, install=True)
    check(not _re.search("[А-яЁё]", sc), "в скрипте сервера нет кириллицы")
    check("profile shortlived" in sc and "sha512sum" in sc and "admin off" in sc, "сертификат на IP, проверка суммы Caddy, без админки")
    check("tls internal" in vps.sub_script("203.0.113.9", {"AbCdEfGh23456789": []}, tls="internal"), "режим проверки")
    for bad in ("../etc", "a b", "short"):
        try:
            vps.sub_script("203.0.113.9", {bad: []})
            check(False, f"метка «{bad}» не должна пройти")
        except vps.VpsError:
            pass
    check(vps.parse_sub_result("2096|yes") == (2096, True), "ответ сервера")
    pp, pin = vps.parse_sub_pin("2096|no|closed80|2097|" + "ab" * 32)
    key = vps.enigma_key("203.0.113.9", pp, "AbCdEfGh23456789", pin)
    from pult import subscription as _sub, netutil as _nu
    url = _sub.normalize_url(key)
    check(pp == 2097 and len(key) < 80 and url == f"https://203.0.113.9:2097/AbCdEfGh23456789#pin={pin}" and _nu.cert_pin_of(url) == pin,
          "короткий ключ Enigma: enigma://адрес:порт/метка#отпечаток → https с проверкой по отпечатку")
    check(_nu.cert_pin_of("https://x/y#pin=short") == "" and _nu.cert_pin_of("https://x/y") == "", "без отпечатка — обычная проверка")
    check(vps.parse_sub_full("2096|no|closed80") == (2096, False, "closed80") and vps.parse_sub_full("2096|no|busy80:nginx")[2] == "busy80:nginx",
          "причина, почему нет сертификата")
    for bad in ("2096|no|rm -rf", "2096|no|busy80:a b"):
        try:
            vps.parse_sub_full(bad)
            check(False, f"«{bad}» не должно пройти")
        except vps.VpsError:
            pass
    check(vps.sub_url("2001:db8::1", 2096, "T") == "https://[2001:db8::1]:2096/T", "IPv6 в скобках")
    old_backend = secure.BACKEND
    secure.BACKEND = (lambda b: b, lambda b: b)
    with tempfile.TemporaryDirectory() as tmp:
        e = make_engine(tmp)
        try:
            h = {"id": "s1", "host": "198.51.100.8", "port": 22, "user": "root", "name": "My", "status": "ok", "key": "k",
                 "friends": [{"id": "0c3f2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b", "name": "Pal", "links": ["vless://f1@198.51.100.8:443#Pal"]}]}
            e.settings["vps_hosts"] = [h]
            e.settings["manual_links"] = ["vless://me@198.51.100.8:443#My", "awg://x@198.51.100.8:1#My", "vless://z@192.0.2.1:443#Other"]
            sent = []
            e._vps_run = lambda target, body, what, timeout=300.0: (sent.append(body), "2096|yes||2097|" + "cd" * 32)[1]
            key = e.vps_sub("s1")
            check(key.startswith("enigma://198.51.100.8:2097/"), "главный ключ — короткий ключ Enigma")
            url = e.vps_view()[0]["sub"]["url"]
            check(_re.fullmatch(r"https://198\.51\.100\.8:2096/[A-Za-z0-9]{16}", url), "короткая ссылка")
            files = e._vps_sub_files(h)
            mine = b64.b64decode(next(l.split(" ", 1)[1] for l in sent[-1].splitlines() if l.startswith(h["sub"]["me"] + " "))).decode()
            check("vless://me@" in mine and "awg://" not in mine and "192.0.2.1" not in mine, "у тебя — свои подключения этого сервера")
            ftok = h["friends"][0]["sub"]
            check(files[ftok] == h["friends"][0]["links"] and "vless://me@" not in "".join(files[ftok]), "у друга — только его ключ")
            check(e.share_text("friend:0c3f2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b").endswith("/" + ftok), "QR для друга — его короткая ссылка")
            fid = "0c3f2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b"
            check(e.share_alt("friend:" + fid) == "friendlong:" + fid and e.share_text("friendlong:" + fid) == h["friends"][0]["links"][0]
                  and e.share_alt("friendlong:" + fid) == "friend:" + fid, "у друга можно показать и прежний длинный ключ")
            e.vps_friend_remove("s1", "0c3f2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b")
            check(ftok not in sent[-1], "удалил друга — его ссылки больше нет на сервере")
            check(e.vps_view()[0]["sub"]["url"] == url, "окно показывает ссылку")
            ll = e.vps_long_links("s1")
            check(any(x["who"] == "me" and x["link"].startswith("vless://me@") and x["name"] == "My" for x in ll)
                  and not any("192.0.2.1" in x["link"] for x in ll), "«Длинные ключи»: свои ключи этого сервера")
            check(not any(url in ln for ln in e.logs), "ссылка не попадает в журнал")
        finally:
            secure.BACKEND = old_backend
            e.shutdown()


@case("Коды проблем (1.38.2): у каждой проблемы в коде есть код, коды не повторяются, FAQ.md совпадает с таблицей")
def t_problem_codes():
    from pult import codes
    keys = set()
    for name in os.listdir(os.path.join(APP_DIR, "pult")):
        if name.endswith(".py") and name != "selftest.py":
            text = open(os.path.join(APP_DIR, "pult", name), encoding="utf-8").read()
            keys |= {codes.key_of(k) for k in re.findall(r'self\.problem\(\s*f?"([a-z_]+)', text)}
    missing = sorted(k for k in keys if k not in codes.CODES)
    check(not missing, f"проблемы без кода (допиши в pult/codes.py): {missing}")
    all_codes = [c[0] for c in codes.CODES.values()]
    check(len(all_codes) == len(set(all_codes)) and all(re.fullmatch(r"E-\d{3}", c) for c in all_codes),
          "коды повторяются или не вида E-123")
    check(codes.code_for("sub_expire:abc") == codes.CODES["sub"][0] and codes.code_for("nope") == "", "ключи подписок")
    faq = os.path.join(APP_DIR, "FAQ.md")
    if os.path.isdir(os.path.join(APP_DIR, "build")):  # 1.39.3: в установленной программе FAQ — для канала, не проверяем
        check(os.path.isfile(faq) and open(faq, encoding="utf-8").read() == codes.faq_markdown(),
              "FAQ.md устарел — python build/faq.py")
    with tempfile.TemporaryDirectory() as tmp:
        e = make_engine(tmp)
        try:
            e.problem("connect", "Не удалось подключиться")
            item = next(p for p in e.problems_list() if p["key"] == "connect")
            check(item.get("code") == "E-101" and "E-101" in e.problem_report(), "код в карточке и в отчёте")
        finally:
            e.shutdown()


@case("Выпуск: адреса обновления вписываются в ПК и телефон, latest.json подписан, без ключа — отказ")
def t_release_manifest():
    import shutil as _sh
    if not os.path.isfile(os.path.join(APP_DIR, "build", "release_keys.py")):
        return  # 1.39.3: установленная программа — папки сборки нет, проверять нечего (проверяется при выпуске)
    sys.path.insert(0, os.path.join(APP_DIR, "build"))
    import release_files
    import release_keys
    from pult import update
    key = release_keys.generate(1024)
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    old_env = os.environ.get("RELEASE_KEY")
    try:
        java_rel = os.path.join("android", "app", "src", "main", "java", "com", "pultvpn", "app", "core", "Update.java")
        os.makedirs(os.path.join(tmp, "pult"))
        os.makedirs(os.path.dirname(os.path.join(tmp, java_rel)))
        _sh.copy(os.path.join(APP_DIR, "pult", "update.py"), os.path.join(tmp, "pult", "update.py"))
        _sh.copy(os.path.join(APP_DIR, java_rel), os.path.join(tmp, java_rel))
        check(not release_files.inject_urls(tmp, "not a repo"), "без репозитория адреса не вписываются")
        check(release_files.inject_urls(tmp, "owner/enigma"), "адреса вписаны")
        py = open(os.path.join(tmp, "pult", "update.py"), encoding="utf-8").read()
        jv = open(os.path.join(tmp, java_rel), encoding="utf-8").read()
        check('UPDATE_URL = "https://raw.githubusercontent.com/owner/enigma/updates/latest.json"' in py
              and 'UPDATE_URLS: list = ["https://cdn.jsdelivr.net/gh/owner/enigma@updates/latest.json"]' in py,
              "в программе: GitHub и зеркало jsDelivr")
        check('URL = "https://raw.githubusercontent.com/owner/enigma/updates/latest.json";' in jv
              and 'URLS = {"https://cdn.jsdelivr.net/gh/owner/enigma@updates/latest.json"};' in jv, "в приложении — те же")
        out = os.path.join(tmp, "out")
        os.makedirs(out)
        with open(os.path.join(out, "Enigma-9.9.9-update.zip"), "wb") as f:
            f.write(b"zip")
        with open(os.path.join(out, "Enigma-9.9.8.apk"), "wb") as f:
            f.write(b"apk")
        os.environ.pop("RELEASE_KEY", None)
        try:
            release_files.make_manifest(out, "owner/enigma", "v9.9.9")
            check(False, "без ключа подписи latest.json не делается")
        except SystemExit:
            pass
        os.environ["RELEASE_KEY"] = json.dumps({"n": str(key["n"]), "e": key["e"], "d": str(key["d"])})
        for bad in (("owner/enigma", "v9.9.9; rm -rf /", ""), ("owner/enigma", "v9.9.9", "1.0 && x")):
            try:
                release_files.make_manifest(out, *bad)
                check(False, f"неверные параметры должны отклоняться: {bad}")
            except SystemExit:
                pass
        path = release_files.make_manifest(out, "owner/enigma", "v9.9.9", "9.0.0")
        m = update.unpack(json.load(open(path, encoding="utf-8")), {"n": key["n"], "e": key["e"]})
        check(m and m["version"] == "9.9.9" and m["min_version"] == "9.0.0", f"подпись и версия: {m}")
        check(len(m["pc"]["urls"]) == 3 and "cdn.jsdelivr.net" in m["pc"]["urls"][1]
              and m["pc"]["sha256"] == hashlib.sha256(b"zip").hexdigest(), "архив для ПК: три адреса и контрольная сумма")
        check(m["android"]["version"] == "9.9.8" and not any("jsdelivr" in u for u in m["android"]["urls"])
              and "updates-android" in m["android"]["urls"][0], "APK — своя ветка, без jsDelivr (лимит 50 МБ)")
    finally:
        if old_env is None:
            os.environ.pop("RELEASE_KEY", None)
        else:
            os.environ["RELEASE_KEY"] = old_env
        shutil.rmtree(tmp, ignore_errors=True)


@case("Обновление программы: подпись выпуска, контрольная сумма, установка при запуске, данные не трогаются")
def t_app_update():
    import hashlib as _hl
    import io
    import zipfile as _zf
    from pult import update
    if not os.path.isfile(os.path.join(APP_DIR, "build", "release_keys.py")):
        return  # 1.39.3: установленная программа — папки сборки нет, проверять нечего (проверяется при выпуске)
    sys.path.insert(0, os.path.join(APP_DIR, "build"))
    import release_keys
    key = release_keys.generate(1024)
    old = (update.UPDATE_URL, dict(update.PUBLIC_KEY), update.ALLOW_HTTP)
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        buf = io.BytesIO()
        with _zf.ZipFile(buf, "w") as z:
            z.writestr("VedomyjVPN/pult/hello_update.txt", "новая версия")
            z.writestr("VedomyjVPN/main_new.txt", "main")
            z.writestr("VedomyjVPN/data/settings.json", "{}")       # данные обновление не трогает
            z.writestr("VedomyjVPN/bin/xray", "x")                  # ядро тоже
            z.writestr("../escape.txt", "x")                        # чужие пути — тем более
        archive = buf.getvalue()
        manifest = {"version": "99.0.0", "notes": "Тест", "pc": {"url": f"http://127.0.0.1:{WEB}/release/app.zip",
                                                                 "sha256": _hl.sha256(archive).hexdigest()}}
        signed = update.pack(manifest, key["n"], key["d"])
        RELEASE.update({"latest.json": json.dumps(signed).encode(), "app.zip": archive})
        forged = dict(signed, payload=signed["payload"].replace("99.0.0", "99.0.1"))
        RELEASE["forged.json"] = json.dumps(forged).encode()
        RELEASE["test-vector.json"] = json.dumps({"n": str(key["n"]), "signed": signed}).encode()
        update.UPDATE_URL = f"http://127.0.0.1:{WEB}/release/latest.json"
        update.PUBLIC_KEY = {"n": key["n"], "e": key["e"]}
        update.ALLOW_HTTP = True
        check(update.newer("1.10.0", "1.9.9") and not update.newer("1.5.0", "1.5.0"), "сравнение версий")
        try:
            update.fetch_manifest(url=f"http://127.0.0.1:{WEB}/release/forged.json")
            check(False, "подменённый выпуск должен отклоняться")
        except update.UpdateError as exc:
            check("подпись" in str(exc), f"подмена: {exc}")
        e = make_engine(tmp)
        e.startup()
        r = e.app_update_check()
        check(r["newer"] and r["staged"] and e.state()["app_update"]["info"]["staged"], f"скачано и подготовлено: {r}")
        staged = os.path.join(e.paths.data_dir, "update", "files")
        check(os.path.isfile(os.path.join(staged, "pult", "hello_update.txt"))
              and not os.path.exists(os.path.join(staged, "data")) and not os.path.exists(os.path.join(staged, "bin"))
              and not os.path.exists(os.path.join(tmp, "escape.txt")), "в обновлении только файлы программы")
        e.shutdown()
        e = None
        with open(os.path.join(tmp, "data", "settings.json"), encoding="utf-8") as f:
            before = f.read()
        check(update.apply_staged(tmp) == "99.0.0", "обновление ставится при запуске")
        check(os.path.isfile(os.path.join(tmp, "pult", "hello_update.txt")) and os.path.isfile(os.path.join(tmp, "main_new.txt"))
              and not os.path.isdir(os.path.join(tmp, "data", "update")), "файлы на месте, временная папка убрана")
        with open(os.path.join(tmp, "data", "settings.json"), encoding="utf-8") as f:
            check(f.read() == before, "настройки не тронуты")
        # повреждённый архив не ставится
        RELEASE["app.zip"] = archive + b"x"
        e = make_engine(tmp)
        e.startup()
        try:
            e.app_update_check()
            check(False, "повреждённый архив должен отклоняться")
        except update.UpdateError:
            pass
        check(not os.path.isdir(os.path.join(e.paths.data_dir, "update")), "повреждённое обновление не остаётся")
        # 1.38.2: зеркала — подменённое и отстающее не выбираются, архив берётся со второго адреса
        RELEASE["app.zip"] = archive
        m2 = {"version": "99.2.0", "notes": "", "min_version": "99.0.0",
              "pc": {"urls": [f"http://127.0.0.1:{WEB}/release/missing.zip", f"http://127.0.0.1:{WEB}/release/app.zip"],
                     "sha256": _hl.sha256(archive).hexdigest()}}
        RELEASE["mirror.json"] = json.dumps(update.pack(m2, key["n"], key["d"])).encode()
        old_urls = list(update.UPDATE_URLS)
        update.UPDATE_URLS = [f"http://127.0.0.1:{WEB}/release/forged.json", f"http://127.0.0.1:{WEB}/release/mirror.json",
                              f"http://127.0.0.1:{WEB}/release/gone.json"]
        try:
            got = update.fetch_manifest()
            check(got.get("version") == "99.2.0", f"зеркала: выбрана новейшая верная версия, а не {got.get('version')}")
            check(update.critical(got), "min_version выше текущей — обновление важное")
            r2 = e.app_update_check()
            check(r2["staged"] and r2.get("critical"), f"архив скачан со второго адреса: {r2}")
            update.UPDATE_URLS = [f"http://127.0.0.1:{WEB}/release/forged.json"]
            saved = update.UPDATE_URL
            update.UPDATE_URL = f"http://127.0.0.1:{WEB}/release/gone.json"
            try:
                update.fetch_manifest()
                check(False, "одни подделки и пустые зеркала — ошибка")
            except update.UpdateError as exc:
                check("подпись" in str(exc), f"о подделке сказано прямо: {exc}")
            update.UPDATE_URL = saved
        finally:
            update.UPDATE_URLS = old_urls
        update.UPDATE_URL = ""
        try:
            e.app_update_check()
            check(False, "без адреса выпуска проверка не идёт")
        except RuntimeError:
            pass
    finally:
        update.UPDATE_URL, update.PUBLIC_KEY, update.ALLOW_HTTP = old
        RELEASE.clear()
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("История качества, VPN на время, умные уведомления, трафик за день")
def t_quality_timer():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.test_all()
        good = [x for x in e.servers if (x.result or {}).get("ok")]
        a, b = good[0], good[1]
        key = e._rank_key()
        check(key(a.result) is not None, "оценка работает")
        # часы подальше от текущего: фоновые проверки во время теста пишут историю в текущий час
        now_h = time.localtime().tm_hour
        bad_h, calm_h = (now_h + 12) % 24, (now_h + 6) % 24
        e.settings["server_hist"] = {}
        for _ in range(6):  # сервер a в «плохой» час часто отказывает
            e._note_quality(a.key, False, hour=bad_h)
        e._note_quality(a.key, True, hour=bad_h)
        check(e.hour_penalty(a.key, hour=bad_h) > 1000 and e.hour_penalty(a.key, hour=calm_h) == 0
              and e.hour_penalty(b.key, hour=bad_h) == 0, "в «плохой» час сервер штрафуется, в другие — нет")
        e.settings["server_hist"] = {}
        # VPN на время
        e.connect_for(30)
        check(e.connected and e.vpn_until > time.time() + 29 * 60 and e.state()["vpn_until"], "VPN на 30 минут")
        e.vpn_until = time.time() - 1
        e.tray_queue.clear()
        e._vpn_timer()
        wait_idle(e)
        check(not e.connected and e.vpn_until == 0 and e.tray_queue, "время вышло — выключен и сказано об этом")
        e.settings["smart_notices"] = False
        e.tray_queue.clear()
        e.tell("тест")
        check(not e.tray_queue, "умные уведомления выключаются")
        # трафик за день и месяц
        e._count_traffic(3000, 1000)
        tt = e.state()["traffic_totals"]
        check(tt["today"]["vpn"] == 3000 and tt["month"]["direct"] == 1000, f"трафик за день: {tt}")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Горячая клавиша: разбор сочетаний")
def t_hotkey():
    from pult import tray
    check(tray.parse_hotkey("Ctrl+Alt+V") == (tray.MOD_CONTROL | tray.MOD_ALT, ord("V")), "Ctrl+Alt+V")
    check(tray.parse_hotkey("ctrl + shift + f9") == (tray.MOD_CONTROL | tray.MOD_SHIFT, 0x78), "Ctrl+Shift+F9")
    for bad in ("V", "Ctrl+", "Ctrl+Alt+Пробел", "Foo+V", "Ctrl+F13", ""):
        check(tray.parse_hotkey(bad) is None, f"неверное сочетание отклоняется: {bad!r}")


@case("Проверка сайта, режим для игр, аккуратное автообновление")
def t_site_games_updates():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        url = f"http://127.0.0.1:{WEB}/generate_204"
        r = e.check_site(url)
        check(r["results"]["direct"]["state"] == "ok" and "без VPN" in r["verdict"], f"проверка без подключения: {r}")
        try:
            e.check_site("not a site")
            check(False, "мусор вместо адреса должен давать понятную ошибку")
        except RuntimeError:
            pass
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.connect(e.best())
        r = e.check_site(url)
        check("Сайт отвечает" in r["verdict"] and not r["action"] and r["route"] == "auto", f"проверка при подключении: {r}")
        e.settings["game_mode"] = True
        ranked = tester.ranked(e.servers, key=tester.game_score)
        check(ranked and e.best().key == ranked[0].key, "режим для игр должен выбирать сервер по пингу")
        check(e.state()["backup"] is not None, "в состоянии нет запасного сервера для Автоперехода")
        e.settings.update(auto_update_hours=6, last_sub_update=0, geo_update_hours=0, core_update_hours=0)
        e._auto_update_check()
        deadline = time.time() + 15
        while time.time() < deadline and (e.is_busy() or not e.settings.get("last_sub_update")):
            time.sleep(0.1)
        check(e.settings.get("last_sub_update"), "автообновление серверов не сработало")
        check(e.connected, "автообновление не должно разрывать подключение")
    finally:
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


SAMPLE_BAT = """@echo off
chcp 65001 > nul
cd /d "%~dp0"
call service.bat status_zapret
set "BIN=%~dp0bin\\"
set "LISTS=%~dp0lists\\"
cd /d %BIN%

start "zapret: %~n0" /min "%BIN%winws.exe" --wf-tcp=80,443,%GameFilterTCP% --wf-udp=443,50000-50100,%GameFilterUDP% ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" --hostlist-exclude="%LISTS%list-exclude.txt" --dpi-desync=fake ^
--dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
--filter-tcp=443 --hostlist="%LISTS%list-user.txt" --dpi-desync=multisplit --dpi-desync-split-pos=1
"""

FAKE_WINWS = """#!/usr/bin/env python3
import sys, time
open(sys.argv[0] + ".args", "w").write(" ".join(sys.argv[1:]))
while True:
    time.sleep(1)
"""

FAKE_CIADPI = """#!/usr/bin/env python3
import socket, sys
port = int(sys.argv[sys.argv.index("-p") + 1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(8)
while True:
    c, _ = s.accept(); c.close()
"""


def _fake_dpi_install(e):
    """Имитация скачанных zapret и ByeDPI: три стратегии zapret и «ciadpi», который просто слушает порт."""
    zdir = e.dpi_paths.zapret_dir
    os.makedirs(os.path.join(zdir, "bin"), exist_ok=True)
    os.makedirs(os.path.join(zdir, "lists"), exist_ok=True)
    with open(os.path.join(zdir, "lists", "list-general.txt"), "w", encoding="utf-8") as f:
        f.write("youtube.com\n")
    with open(e.dpi_paths.winws, "w", encoding="utf-8") as f:
        f.write(FAKE_WINWS)
    os.chmod(e.dpi_paths.winws, 0o755)
    line = 'start "zapret: %~n0" /min "%BIN%winws.exe" --wf-tcp=443 --hostlist="%LISTS%list-general.txt" --mark={}\n'
    for name in ("general", "general (ALT)", "general (ALT2)"):
        with open(os.path.join(zdir, name + ".bat"), "w", encoding="utf-8") as f:
            f.write('set "BIN=%~dp0bin\\"\nset "LISTS=%~dp0lists\\"\n' + line.format(name.replace(" ", "_")))
    with open(os.path.join(zdir, "service.bat"), "w", encoding="utf-8") as f:
        f.write('start "" "%BIN%winws.exe" --must-not-be-used\n')
    with open(os.path.join(zdir, "version.txt"), "w", encoding="utf-8") as f:
        f.write("1.0")
    os.makedirs(e.dpi_paths.byedpi_dir, exist_ok=True)
    with open(e.dpi_paths.ciadpi, "w", encoding="utf-8") as f:
        f.write(FAKE_CIADPI)
    os.chmod(e.dpi_paths.ciadpi, 0o755)


SAMPLE_BAT2 = r"""@echo off
chcp 65001 > nul
cd /d "%~dp0"
call service.bat status_zapret
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
cd /d %BIN%

start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,%GameFilterTCP% --wf-udp-out=443,%GameFilterUDP% %YoutubeWSOptions% ^

--lua-init=@"%LUA%blobs.lua" ^
--lua-init=@"%LUA%zapret-lib.lua" ^

--template=i ^
--ipset-exclude="%LISTS%ipset-exclude.txt" --ipset-exclude="%LISTS%ipset-exclude-user.txt" ^
--new ^

%YoutubeWSProfile% ^
--name="Domain Quic" ^
--filter-udp=443 ^
--hostlist="%LISTS%list-general.txt"         --hostlist="%LISTS%list-general-user.txt" ^
--lua-desync=fake:blob=quic_google2:repeats=4
"""


@case("Zapret 2.0 (Flowseal, декабрь 2026): winws2.exe, скрипты lua, пустые строки между блоками")
def t_zapret2():
    root = "C:\\zapret" if sys.platform == "win32" else "/opt/zapret"
    args = dpi.parse_strategy(SAMPLE_BAT2, root)
    lua = os.path.join(root, "lua") + os.sep
    check(args is not None and args[0] == "--wf-tcp-out=80,443,12" and args[1] == "--wf-udp-out=443,12",
          f"команда winws2.exe найдена, игровой фильтр подставлен: {args[:2] if args else args}")
    check(f"--lua-init=@{lua}blobs.lua" in args and f"--lua-init=@{lua}zapret-lib.lua" in args,
          "скрипты lua — из папки сборки, кавычки убраны")
    check("--name=Domain Quic" in args and args[-1] == "--lua-desync=fake:blob=quic_google2:repeats=4"
          and "^" not in args and "" not in args and "--new" in args,
          f"пустые строки после «^» — продолжение команды, ничего не потеряно: {args[-3:]}")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        paths = dpi.DpiPaths(os.path.join(tmp, "bin"), tmp)
        os.makedirs(os.path.join(paths.zapret_dir, "bin"))
        check(not paths.zapret_installed(), "пустая папка — zapret не скачан")
        open(paths.winws2, "w").close()
        check(paths.zapret_installed() and paths.winws == paths.winws2 and paths.winws_kind == "winws2",
              "сборка 2.0 — запускается winws2.exe")
        with open(os.path.join(paths.zapret_dir, "general.bat"), "w", encoding="utf-8") as f:
            f.write(SAMPLE_BAT2)
        st = dpi.list_strategies(paths.zapret_dir)
        check([x["name"] for x in st] == ["general"], f"стратегии сборки 2.0 видны: {st}")
        # архив 2.0: внутри bin/winws2.exe, а не bin/winws.exe — распаковка находит сборку
        import zipfile
        zp = os.path.join(tmp, "z.zip")
        with zipfile.ZipFile(zp, "w") as z:
            z.writestr("zapret-discord-youtube-2.0.0/bin/winws2.exe", b"W2")
            z.writestr("zapret-discord-youtube-2.0.0/general.bat", SAMPLE_BAT2)
        found = dpi._extract(zp, os.path.join(tmp, "new"), dpi.ZAPRET_MARKERS)
        check(os.path.isfile(os.path.join(found, "bin", "winws2.exe")), "архив 2.0 распознан")
        # помощник с правами администратора: winws2 — только со скриптами lua из папки сборки
        from pult import admin_helper
        h = admin_helper.Helper.__new__(admin_helper.Helper)
        h.allowed = {"winws2": admin_helper._norm(paths.winws2), "winws": admin_helper._norm(paths.winws1)}
        h.src = {}
        h.data_dir = os.path.join(tmp, "data")
        own = os.path.join(paths.zapret_dir, "lua", "blobs.lua")
        # 1.39.4: строгая проверка параметров не ломает настоящие стратегии сборок (2.0 и прежней)
        err = h._check_args("winws2", st[0]["args"], os.path.dirname(paths.winws2))
        check(err == "", f"стратегия сборки 2.0 не прошла проверку помощника: {err}")
        old_args = dpi.parse_strategy(SAMPLE_BAT, paths.zapret_dir + os.sep) or []
        err = h._check_args("winws", old_args, os.path.dirname(paths.winws1))
        check(old_args and err == "", f"стратегия прежней сборки не прошла проверку помощника: {err}")
        extra = dpi.exclude_ips_every_profile(st[0]["args"], ["203.0.113.5"])
        check(h._check_args("winws2", extra, os.path.dirname(paths.winws2)) == "", "исключения адресов VPN не прошли проверку")
        check(h._check_args("winws2", ["--wf-tcp-out=443", f"--lua-init=@{own}"]) == ""
              and h._check_args("winws2", ["--lua-init=@" + os.path.join(tmp, "evil.lua")]) != ""
              and h._check_args("winws2", ["--debug=1"]) != "",
              "чужой скрипт lua или отладка — помощник откажет")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Zapret не трогает адаптер VPN (TUN): только настоящий адаптер; режим для игр не берёт сервер без данных")
def t_zapret_iface():
    W = engmod.dpi.ZapretRunner.with_iface
    args = ["--wf-tcp=80,443", "--wf-udp=443", "--filter-tcp=443", "--hostlist=list-google.txt", "--new", "--x"]
    got = W(args, 12)
    check(got[0] == "--wf-iface=12" and got[1:] == args, f"номер адаптера — первым, до профилей: {got[:2]}")
    check(W(args, 0) == args, "адаптер неизвестен — как было (лучше, чем угадывать)")
    check(W(["--wf-raw=@x.txt"] + args, 7) == ["--wf-raw=@x.txt"] + args, "свой фильтр сборки не трогаем")
    check(W(["--wf-iface=3"] + args, 7)[0] == "--wf-iface=3", "уже указан — не дублируем")

    class Helper:
        def __init__(self):
            self.calls = []

        def start(self, name, kind, a, cwd):
            self.calls.append(list(a))
            return {"ok": True}

        def status(self, name):
            return {"running": True}

        def stop(self, name):
            pass

    class P:
        winws_kind, winws = "winws", "/x/bin/winws.exe"

        def zapret_installed(self):
            return True
    h = Helper()
    z = engmod.dpi.ZapretRunner(P(), h, iface=lambda: 9)
    z.start({"name": "general", "args": ["--wf-tcp=443"]})
    check(h.calls[-1][0] == "--wf-iface=9" and z.running_iface == 9, f"запуск — на адаптере 9: {h.calls[-1]}")

    def broken():
        raise OSError("нет PowerShell")
    z = engmod.dpi.ZapretRunner(P(), h, iface=broken)
    z.start({"name": "general", "args": ["--wf-tcp=443"]})
    check(h.calls[-1] == ["--wf-tcp=443"] and z.running_iface == 0, "номер не узнать — zapret всё равно запускается")
    # 1.34: номер не узнать, а TUN включён — не запускаем (иначе zapret ломает сайты внутри туннеля)
    n = len(h.calls)
    z = engmod.dpi.ZapretRunner(P(), h, iface=lambda: 0, tun_on=lambda: True)
    try:
        z.start({"name": "general", "args": ["--wf-tcp=443"]})
        check(False, "без адаптера и с TUN zapret не должен запускаться")
    except engmod.dpi.DpiError as exc:
        check(len(h.calls) == n and not z.running_name, "без адаптера и с TUN — не запущен")
        prev = i18n.lang()
        i18n.set_lang("en")
        try:
            en = i18n.tr(str(exc))
        finally:
            i18n.set_lang(prev)
        check(en != str(exc) and "Ports only" in en, f"причина переводится: {en}")
    z = engmod.dpi.ZapretRunner(P(), h, iface=lambda: 12, tun_on=lambda: True)
    z.start({"name": "general", "args": ["--wf-tcp=443"]})
    check(h.calls[-1][0] == "--wf-iface=12", "с TUN и найденным адаптером — запуск на нём")
    # в поиске адаптера туннели (свой TUN, WireGuard, TAP…) исключены, есть запасной путь без «-Physical» (PPPoE)
    import re as _re
    check(all(x in engmod.tun.TUNNEL_RX for x in ("Wintun", "WireGuard", "TAP-Windows")), "туннели в исключениях")
    check(not _re.search(engmod.tun.TUNNEL_RX, "Intel(R) Ethernet Connection I219-V", _re.I)
          and not _re.search(engmod.tun.TUNNEL_RX, "Realtek PCIe GbE Family Controller", _re.I)
          and not _re.search(engmod.tun.TUNNEL_RX, "WAN Miniport (PPPOE)", _re.I), "настоящие адаптеры не исключаются")
    # адреса VPN-серверов — в исключения zapret (своя часть файла; строки пользователя остаются)
    d = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        ex = os.path.join(d, "ipset-exclude-user.txt")
        with open(ex, "w", encoding="utf-8") as f:
            f.write("10.0.0.0/8\n")
        a2 = [f"--ipset-exclude={os.path.join(d, 'ipset-exclude.txt')}", f"--ipset-exclude={ex}", "--new"]
        check(engmod.dpi.exclude_file(a2) == ex, "пишем в свой список сборки (…-user.txt)")
        check(engmod.dpi.set_exclude_ips(a2, {"203.0.113.7", "198.51.100.2"}), "список поменялся")
        txt = open(ex, encoding="utf-8").read()
        check("10.0.0.0/8" in txt and "203.0.113.7" in txt and "198.51.100.2" in txt, "строки пользователя остались, серверы добавлены")
        check(not engmod.dpi.set_exclude_ips(a2, {"198.51.100.2", "203.0.113.7"}), "те же адреса — файл не трогаем (без лишних перезапусков)")
        engmod.dpi.set_exclude_ips(a2, {"192.0.2.1"})
        txt = open(ex, encoding="utf-8").read()
        check("203.0.113.7" not in txt and "192.0.2.1" in txt and txt.count(engmod.dpi.EXCLUDE_BEGIN) == 1, "своя часть заменяется, не копится")
        check(not engmod.dpi.set_exclude_ips(["--new"], {"192.0.2.1"}), "в сборке нет исключений — ничего не пишем")
        # 1.35.2: исключение — в каждом профиле с обработкой (у zapret оно действует только внутри профиля)
        tok = f"--ipset-exclude={ex}"
        a3 = ["--wf-tcp=80,443", "--filter-tcp=443", "--hostlist=list.txt", tok, "--dpi-desync=fake", "--new",
              "--filter-tcp=80", "--filter-l7=http", "--lua-desync=fake:blob=x", "--new",
              "--filter-udp=443", "--ipset=ipset-all.txt", tok, "--lua-desync=fake", "--new", "--skip"]
        got = engmod.dpi.exclude_every_profile(a3)
        profs, cur = [], []
        for x in got + ["--new"]:
            if x == "--new":
                profs.append(cur)
                cur = []
            else:
                cur.append(x)
        check([p.count(tok) for p in profs] == [1, 1, 1, 0], f"исключение в каждом профиле с обработкой: {got}")
        check(got[0] == "--wf-tcp=80,443" and got.count("--new") == 3, "общие параметры и профили на месте")
        check(engmod.dpi.exclude_every_profile(["--new", "--dpi-desync=fake"]) == ["--new", "--dpi-desync=fake"],
              "в сборке нет исключений — параметры не трогаем")
        # 1.36.2: сборка не приняла исключение в каждом профиле («failed to register ipset») — запуск как раньше
        import types
        calls = []

        def fake_start(name, kind, args, cwd):
            calls.append(list(args))
            if sum(1 for x in args if x == tok) > 2:
                return {"ok": False, "error": "github version v1.0.7 (038c97e5) lua_compat_ver 6 failed to register ipset "
                                              f"'{ex}'"}
            return {"ok": True}
        fpaths = types.SimpleNamespace(zapret_installed=lambda: True, winws_kind="winws", winws=os.path.join(d, "winws.exe"))
        runner = engmod.dpi.ZapretRunner(fpaths, types.SimpleNamespace(start=fake_start, stop=lambda n: None))
        runner.start({"name": "x", "args": a3})
        check(len(calls) == 2 and calls[1] == a3 and runner.no_extra_exclude and runner.running_name == "x",
              f"не принял — второй запуск с параметрами сборки как есть: {len(calls)}")
        runner.start({"name": "x", "args": a3})
        check(len(calls) == 3 and calls[2] == a3, "дальше сразу как есть, без лишней попытки")
        # 1.36.3: zapret2 — не файл в каждом профиле, а адреса серверов прямо в параметрах (файл он не принимал)
        calls.clear()
        fpaths2 = types.SimpleNamespace(zapret_installed=lambda: True, winws_kind="winws2", winws=os.path.join(d, "winws2.exe"))
        runner2 = engmod.dpi.ZapretRunner(fpaths2, types.SimpleNamespace(start=fake_start, stop=lambda n: None))
        runner2.exclude_ips = ["203.0.113.5"]
        runner2.start({"name": "x", "args": a3})
        check(len(calls) == 1 and calls[0].count("--ipset-exclude-ip=203.0.113.5") == 3 and calls[0].count(tok) == 2
              and not runner2.no_extra_exclude, f"zapret2: адреса серверов не в каждом профиле: {calls}")
        check(engmod.dpi.winws_error("github version v1.0.7 (038c97e5) lua_compat_ver 6 failed to register ipset "
                                     "'C:\\Users\\Алекс\\Desktop\\x\\lists\\ipset-exclude-user.txt'")
              == "failed to register ipset 'ipset-exclude-user.txt'", "ошибка zapret — коротко, без версии и папки пользователя")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    if sys.platform == "win32":
        v = tun.physical_ifindex()
        check(isinstance(v, int) and v >= 0, f"номер настоящего адаптера в Windows: {v!r}")
    # режим для игр: сервер с низким пингом, но без данных — назад
    fast_dead = {"ok": True, "ping_ms": 5, "jitter_ms": 1, "speed_ok": False}
    slow_ok = {"ok": True, "ping_ms": 40, "jitter_ms": 3, "speed_ok": True}
    check(tester.game_score(slow_ok) < tester.game_score(fast_dead), "для игр: рабочий сервер лучше «быстрого» без данных")


@case("Ускорение 1.32: главный способ (Zapret / ByeDPI / WARP), «переключаться при неудаче», WARP для YouTube, без VPN")
def t_accel_warp():
    from pult import links, warp
    if sys.platform == "win32":
        return  # настоящий zapret требует прав администратора — проверяется на имитации в Linux
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig_check, old_probe = engmod.dpi.check_targets, tester.probe_data
    works = {"zapret": {"general (ALT2)"}, "byedpi": {"--split 1+s --tlsrec 1+s"}, "warp": True}

    def fake_check(socks_port=None, targets=("youtube", "discord"), timeout=8.0, checks=None):
        if socks_port and socks_port == e.byedpi.port:
            ok = " ".join(e.byedpi.args) in works["byedpi"] and e.byedpi.alive()
        elif socks_port:
            ok = works["warp"]  # вход ядра: YouTube уходит в WARP
        else:
            ok = e.zapret.running_name in works["zapret"] and e.zapret.alive()
        return {t: {"ok": ok, "kbps": 900 if ok else 3, "detail": ""} for t in targets}

    def fake_probe(paths, servers, stop_event=None, exe=None, mask=None):
        return [{"ok": works["warp"], "bytes": 0, "ms": 1, "error": ""} for _ in servers]

    def cfg():
        with open(e.paths.run_config, encoding="utf-8") as f:
            return json.load(f)

    def yt_tag(c):
        r = [x for x in c["routing"]["rules"] if "domain:youtube.com" in x.get("domain", [])]
        return _ot(r[0]) if r else ""

    try:
        e = make_engine(tmp)
        e.dpi_supported = True
        _fake_dpi_install(e)
        engmod.dpi.check_targets = fake_check
        tester.probe_data = fake_probe
        e.startup()
        e.xray_ver = "26.10.31"

        def no_create():
            raise RuntimeError("WARP в этой сети не отвечает ни с одним набором обманок")  # в проверке — без Cloudflare
        e.create_warp = no_create  # без настоящей сети: на GitHub регистрация прошла бы по-настоящему
        # старые настройки (до 1.32) читаются как раньше
        e.settings.update(dpi_main="", zapret_enabled=True, byedpi_role="backup")
        check(e.dpi_main() == "zapret" and e.dpi_fallback() and e._dpi_order() == ["zapret", "byedpi", "warp"],
              f"старые настройки: zapret, запасной ByeDPI → {e._dpi_order()}")
        e.settings.update(byedpi_role="main")
        check(e.dpi_main() == "byedpi", "старое «ByeDPI главный»")
        e.settings.update(zapret_enabled=True, byedpi_role="off")
        check(e._dpi_order() == ["zapret"], f"старое «только zapret» — без переключения: {e._dpi_order()}")
        # новый выбор → старые ключи (их читают подбор стратегий и обновления)
        e.set_dpi({"dpi_main": "byedpi", "dpi_fallback": False})
        check(e.settings["byedpi_role"] == "main" and not e.settings["zapret_enabled"] and e._dpi_order() == ["byedpi"],
              "ByeDPI без переключения")
        e.set_dpi({"dpi_main": "warp", "dpi_fallback": True})
        check(e.settings["zapret_enabled"] and e.settings["byedpi_role"] == "backup"
              and e._dpi_order() == ["warp", "zapret", "byedpi"], f"WARP главный: {e._dpi_order()}")
        st = e.dpi_state()
        check(st["main"] == "warp" and st["fallback"] and not st["warp"]["own"], f"состояние для окна: {st['main']}")
        # своего WARP нет и создать не вышло (нет сети) — WARP пропускается, дальше zapret
        e.settings["zapret_strategy"] = "general (ALT2)"
        e.settings["byedpi_strategy"] = "--split 1+s --tlsrec 1+s"
        got = e.start_dpi(verify=True)
        check(got == "zapret", f"WARP не создать — переключение на zapret: {got!r}")
        # свой WARP есть → YouTube и Discord через WARP
        priv, _ = warp.keypair()
        acct = {"private_key": priv, "peer": warp.PEER_KEY, "v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1"}
        e.add_servers(links.awg_link(warp.build_conf(acct, warp.preset(0)), warp.NAME))
        wait_idle(e)
        check(e.own_warp() is not None and e.warp_accel_ready(), "свой WARP для ускорения готов")
        got = e.start_dpi(verify=True)
        check(got == "warp" and not e.zapret.running_name and not e.byedpi.alive(), f"WARP главный: {got!r}")
        route = e._dpi_route()
        check(route and route["mode"] == "warp" and route["outbound"]["tag"] == "warpaccel"
              and route["outbound"]["protocol"] == "wireguard", "путь YouTube — WARP")
        # с VPN: YouTube — через WARP даже во «Всё через VPN», остальное — через VPN
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.settings["mode"] = "vpn"
        srv = next(x for x in e.servers if x.sub_id != "manual")
        e.connect(srv)
        c = cfg()
        ob = [o for o in c["outbounds"] if o["tag"] == "warpaccel"]
        check(ob and ob[0]["protocol"] == "wireguard" and "dialerProxy" not in json.dumps(ob[0]),
              "WARP для ускорения — напрямую к Cloudflare, не через VPN-сервер")
        check(yt_tag(c) == "warpaccel" and c["outbounds"][0]["tag"] == "proxy", f"YouTube → WARP, остальное → VPN: {yt_tag(c)}")
        check(c.get("dns"), "с WARP ядро само ищет адреса (встроенный DNS)")
        rules = routing.build_rules("vpn", "", "", "", dpi={"mode": "direct", "domains": ["youtube.com"]})
        check(any("domain:youtube.com" in r.get("domain", []) and _ot(r) == "direct" for r in rules),
              "1.34.2: zapret и во «Всё через VPN» ведёт YouTube (включённое ускорение работает в любом режиме)")
        # «Без VPN»: ядро без сервера — YouTube через WARP, остальное напрямую
        e.disconnect()
        e.set_method("off")
        e.method_off()
        check(e.accel_core and not e.connected and e.core_running and e.state()["accel_core"], "ускорение без VPN поднялось")
        c = cfg()
        main = [o for o in c["outbounds"] if o["tag"] == "proxy"]
        check(main and main[0]["protocol"] == "freedom" and yt_tag(c) == "warpaccel",
              f"без VPN: «через VPN» — напрямую, YouTube — WARP: {main[:1]}, {yt_tag(c)}")
        check(not any(o["tag"].startswith(("pin", "m", "bk")) for o in c["outbounds"] if o["tag"] not in ("metrics",)),
              "без VPN — никаких других серверов")
        # WARP перестал работать → переключение при неудаче: zapret; ядро без сервера больше не нужно
        works["warp"] = False
        e.settings["autopilot"] = True
        e._dpi_watch()
        e._dpi_watch()
        wait_idle(e)
        check(e.dpi_mode == "zapret" and not e.accel_core, f"WARP → zapret, ядро остановлено: {e.dpi_mode!r}, {e.accel_core}")
        check(e._dpi_pause.get("warp", 0) > time.time(), "к нерабочему WARP полчаса не возвращаемся")
        # ByeDPI главный без VPN — тоже через ядро
        e._dpi_pause.clear()
        e.set_dpi({"dpi_main": "byedpi", "dpi_fallback": True})
        e.start_dpi(verify=True)
        c = cfg()
        check(e.dpi_mode == "byedpi" and e.accel_core and yt_tag(c) == "byedpi", f"ByeDPI без VPN: {e.dpi_mode!r}")
        # выключили ускорение → ядро остановлено
        e.accel_off()
        check(not e.dpi_mode and not e.accel_core and e.dpi_main() == "off" and not e._dpi_order(), "ускорение выключено")
        # без переключения: WARP главный и не работает → ничего не включается
        works["warp"] = False
        e.set_dpi({"dpi_main": "warp", "dpi_fallback": False})
        check(e.start_dpi(verify=True) == "" and not e.zapret.running_name, "без «переключаться» другие способы не трогаем")
        # можно отключить ядро для «Без VPN» (тогда ByeDPI без VPN не работает, как раньше)
        works["warp"] = True
        e.settings["accel_core"] = False
        e.start_dpi(verify=True)
        check(e.dpi_mode == "warp" and not e.accel_core, "accel_core=False — ядро без сервера не запускается")
        e.set_method("auto")
        check(not e.accel_core, "ушли из «Без VPN» — ядра нет")
    finally:
        engmod.dpi.check_targets, tester.probe_data = orig_check, old_probe
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Zapret и ByeDPI: стратегии, подбор, маршрут, Автопереход и обновление")
def t_dpi():
    root = "C:\\zapret" if sys.platform == "win32" else "/opt/zapret"
    args = dpi.parse_strategy(SAMPLE_BAT, root)
    check(args and args[0] == "--wf-tcp=80,443,12" and args[1] == "--wf-udp=443,50000-50100,12",
          f"разбор .bat: подстановка GameFilter: {args[:2] if args else args}")
    check(os.path.join(root, "lists", "list-general.txt") in args[3] and "--new" in args and "^" not in args,
          f"разбор .bat: пути и переносы строк: {args}")
    check(args[-1] == "--dpi-desync-split-pos=1", "разбор .bat: последний параметр")
    if sys.platform == "win32":
        return  # на Windows настоящий zapret требует прав администратора — остальное проверяется на имитации в Linux
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig_check = engmod.dpi.check_targets
    orig_release, orig_dl_z, orig_dl_b = dpi.latest_release, dpi.download_zapret, dpi.download_byedpi
    works = {"zapret": {"general (ALT2)"}, "byedpi": {"--split 1+s --tlsrec 1+s"}}
    once = {"general"}

    def fake_check(socks_port=None, targets=("youtube", "discord"), timeout=8.0, checks=None):
        if socks_port:
            with socket.create_connection(("127.0.0.1", socks_port), timeout=2):
                pass  # «ByeDPI» действительно слушает порт
            ok = " ".join(e.byedpi.args) in works["byedpi"] and e.byedpi.alive()
        else:
            ok = e.zapret.running_name in works["zapret"] and e.zapret.alive()
            if not ok and e.zapret.running_name in once:
                once.discard(e.zapret.running_name)  # 1.39.3: «через раз» — сработала один раз
                ok = True
        return {t: {"ok": ok, "kbps": 900 if ok else 3, "detail": "" if ok else "очень медленно — похоже на замедление"}
                for t in targets}

    try:
        e = make_engine(tmp)
        e.dpi_supported = True
        _fake_dpi_install(e)
        engmod.dpi.check_targets = fake_check
        e.startup()
        names = [x["name"] for x in dpi.list_strategies(e.dpi_paths.zapret_dir)]
        check(names == ["general", "general (ALT)", "general (ALT2)"], f"список стратегий zapret: {names}")

        best = e.pick_zapret()
        check(best and best["name"] == "general (ALT2)" and not once,
              f"подбор zapret выбрал не ту стратегию (или сработавшую «через раз»): {best}")
        check(e.dpi_mode == "zapret" and e.zapret.alive(), "после подбора zapret должен работать")
        with open(e.dpi_paths.winws + ".args", encoding="utf-8") as f:
            check("--mark=general_(ALT2)" in f.read(), "winws запущен не с той стратегией")
        check(e.settings["dpi_networks"].get(e._net_id(), {}).get("zapret") == "general (ALT2)",
              "стратегия не запомнилась для этой сети")

        best = e.pick_byedpi()
        check(best and best["args"] == "--split 1+s --tlsrec 1+s", f"подбор ByeDPI выбрал не то: {best}")
        check(e.dpi_mode == "zapret", "ByeDPI запасной: после подбора снова должен работать zapret")

        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.settings["mode"] = "smart"  # в режиме «всё через VPN» YouTube и так идёт через сервер
        e.connect(e.best())
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        yt = [r for r in cfg["routing"]["rules"] if "domain:youtube.com" in r.get("domain", [])]
        check(yt and _ot(yt[0]) == "direct", "с zapret YouTube должен идти напрямую, а не через VPN")

        e.set_dpi({"dpi_custom": "https://www.example.org/page\nregexp:.*\nне сайт"})
        check(e.settings["dpi_custom"] == "example.org", f"свои сайты для обхода: {e.settings['dpi_custom']!r}")
        e.start_dpi()
        with open(os.path.join(e.dpi_paths.zapret_dir, "lists", "list-general.txt"), encoding="utf-8") as f:
            check("example.org" in f.read(), "свой сайт не попал в список zapret")

        # zapret перестал справляться → Автопереход: другая стратегия → ByeDPI → VPN
        works["zapret"] = set()
        e.settings["autopilot"] = True
        e._dpi_watch()
        e._dpi_watch()
        wait_idle(e)
        check(e.dpi_mode == "byedpi" and e.byedpi.alive(), f"Автопереход должен перевести на ByeDPI: {e.dpi_mode!r}")
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        ob = [o for o in cfg["outbounds"] if o["tag"] == "byedpi"]
        yt = [r for r in cfg["routing"]["rules"] if "domain:youtube.com" in r.get("domain", [])]
        check(ob and ob[0]["settings"]["servers"][0]["port"] == e.byedpi.port and _ot(yt[0]) == "byedpi",
              "с ByeDPI ядро должно вести YouTube через его прокси")
        e.start_dpi(verify=True)
        check(e.dpi_mode == "byedpi" and not e.zapret.running_name,
              f"при включении с проверкой нерабочий zapret должен уступить ByeDPI: {e.dpi_mode!r}")
        works["byedpi"] = set()
        e._dpi_watch()
        e._dpi_watch()
        wait_idle(e)
        check(e.dpi_mode == "" and not e.byedpi.alive(), "когда ничего не помогает, YouTube должен пойти через VPN")
        check(any(p["key"] == "dpi" for p in e.problems_list()), "нет предупреждения, что обход перестал работать")
        e.settings["mode"] = "vpn"
        rules = routing.build_rules("vpn", "", "", "", dpi={"mode": "direct", "domains": ["youtube.com"]})
        check(any("domain:youtube.com" in r.get("domain", []) and _ot(r) == "direct" for r in rules),
              "1.34.2: и в «Глобальной» маршрутизации YouTube идёт через обход, раз он включён")
        check(not any("domain:youtube.com" in r.get("domain", []) and _ot(r) == "direct"
                      for r in routing.build_rules("vpn", "", "", "", dpi=None)), "ускорение выключено — YouTube через VPN")

        # аккуратное обновление: качаем только новую версию, работающий zapret перезапускается
        works["zapret"] = {"general (ALT2)"}
        e.start_dpi()
        check(e.dpi_mode == "zapret", "zapret не включился снова")
        calls = []
        dpi.latest_release = lambda repo, proxy=None: {"tag_name": "1.0" if repo == dpi.ZAPRET_REPO else "v0.1"}

        def fake_dl(which):
            def dl(paths, proxy=None, rel=None):
                calls.append(which)
                check(which != "zapret" or not e.zapret.alive(), "zapret нужно остановить перед заменой файлов")
                return "x"
            return dl
        dpi.download_zapret, dpi.download_byedpi = fake_dl("zapret"), fake_dl("byedpi")
        with open(os.path.join(e.dpi_paths.byedpi_dir, "version.txt"), "w", encoding="utf-8") as f:
            f.write("0.0")
        e.update_dpi()
        check(calls == ["byedpi"], f"скачивать нужно только то, что обновилось: {calls}")
        dpi.latest_release = lambda repo, proxy=None: {"tag_name": "v2.0"}
        e.update_dpi()
        check(calls[-2:] == ["zapret", "byedpi"] and e.dpi_mode == "zapret" and e.zapret.alive(),
              f"после обновления zapret должен снова работать: {calls}, {e.dpi_mode!r}")
        st = e.state()["dpi"]
        check(st["zapret"]["strategy"] == "general (ALT2)" and st["zapret"]["running"] and st["byedpi"]["results"],
              "в состоянии для интерфейса нет данных обхода")
        # полный контроль: только ByeDPI, только zapret, выключено
        works["byedpi"] = {"--split 1+s --tlsrec 1+s"}
        e.set_dpi({"zapret_enabled": False, "byedpi_role": "main"})
        e.start_dpi(verify=True)
        check(e.dpi_mode == "byedpi" and not e.zapret.running_name, f"«Только ByeDPI»: {e.dpi_mode!r}")
        e.set_dpi({"zapret_enabled": True, "byedpi_role": "off"})
        e.start_dpi(verify=True)
        check(e.dpi_mode == "zapret" and not e.byedpi.alive(), f"«Только Zapret»: {e.dpi_mode!r}")
        e.set_dpi({"zapret_enabled": False, "byedpi_role": "off"})
        e.start_dpi()
        check(e.dpi_mode == "" and not e.zapret.running_name and not e.byedpi.alive(), "«Выключено»: обход должен остановиться")
    finally:
        engmod.dpi.check_targets = orig_check
        dpi.latest_release, dpi.download_zapret, dpi.download_byedpi = orig_release, orig_dl_z, orig_dl_b
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


FAKE_TOOL = """#!/usr/bin/env python3
import sys, time
open(sys.argv[0] + ".args", "w").write(" ".join(sys.argv[1:]))
while True:
    time.sleep(1)
"""

FAKE_TOOL_FAIL = """#!/usr/bin/env python3
import sys
print("FATAL: start tun: access denied")
sys.exit(1)
"""


def _write_tool(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o755)


@case("Режим TUN: три движка, Авто, откат на прокси, защита помощника, DNS")
def t_tun():
    if sys.platform == "win32":
        return  # настоящий TUN требует прав администратора — проверяется на имитации в Linux
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig = (tun.ElevatedXray.start, tun.ElevatedXray.stop, tun.ElevatedXray.alive, tun.ipv6_available)
    fail_xray = {"on": False}

    def el_start(self, config, config_path, wait_for, timeout=15.0, exe=None):
        if fail_xray["on"]:
            raise xray.XrayError("Failed to create TUN device")
        ports_only = dict(config, inbounds=[i for i in config["inbounds"] if "port" in i])
        xray.XrayProcess.start(self, ports_only, config_path + ".ports", wait_for, timeout, exe)  # имитация портов
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(config, f)
        r = self.helper.start(self.NAME, self.kind_for_exe(exe or self.paths.xray), ["run", "-c", config_path])
        check(r.get("ok"), f"помощник не запустил ядро: {r}")
        self.running = True

    def el_stop(self):
        xray.XrayProcess.stop(self)
        orig[1](self)

    def run_cfg():
        with open(e.paths.run_config, encoding="utf-8") as f:
            return json.load(f)

    try:
        tun.ElevatedXray.start, tun.ElevatedXray.stop = el_start, el_stop
        tun.ElevatedXray.alive = lambda self: bool(getattr(self, "_fakes", []))
        tun.ipv6_available = lambda: False
        e = make_engine(tmp)
        e.tun_supported = True
        _write_tool(e.paths.xray, FAKE_TOOL)
        _write_tool(e.tun_paths.singbox, FAKE_TOOL)
        _write_tool(e.tun_paths.tun2proxy, FAKE_TOOL)
        e.startup()
        e.xray_ver = "26.10.31"
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        best = e.best() or e.servers[0]
        e.settings.update(tun_enabled=True, tun_engine="auto", leak_protection=True)

        # Авто: первым пробуется встроенный в Xray TUN
        e.connect(best)
        cfg = run_cfg()
        tin = [i for i in cfg["inbounds"] if i["tag"] == "tun-in"]
        check(e.tun_active == "xray" and e.proc is e.xray_admin and tin, f"Авто должен включить Xray TUN: {e.tun_active!r}")
        st = tin[0]["settings"]
        check(st["autoSystemRoutingTable"] == ["0.0.0.0/0"] and st["autoOutboundsInterface"] == "auto"
              and st.get("autoSystemWfpBlockLeak"), f"настройки адаптера Xray TUN: {st}")
        check(any(r.get("outboundTag") == "dns-out" and r.get("port") == 53 for r in cfg["routing"]["rules"])
              and "dns" in cfg, "DNS из адаптера должен уходить во встроенный DNS ядра")
        check(e.admin.status("xray").get("running"), "ядро должно работать через помощника")
        check(e.settings["tun_engine_auto"] == "xray", "Авто должен запомнить рабочий движок")
        check(e._direct_http() == e.ports["direct_http"] and e._direct_socks() == e.ports["direct"],
              "проверки «без VPN» в режиме TUN должны идти через служебный вход")
        check(e.byedpi.bind_ip == e._phys_ip, "ByeDPI в режиме Xray TUN нужно привязать к основному адаптеру")

        e.settings["leak_protection"] = False
        e.reconnect()
        check("autoSystemWfpBlockLeak" not in [i for i in run_cfg()["inbounds"] if i["tag"] == "tun-in"][0]["settings"],
              "без защиты от утечек фильтры Windows не нужны")

        # Sing-box: ядро работает обычным процессом, адаптер — у sing-box
        e.settings.update(tun_engine="singbox", leak_protection=True, dns_encrypted=True)
        e.reconnect()
        cfg = run_cfg()
        check(e.tun_active == "singbox" and e.proc is e.xray_normal and not e.admin.status("xray").get("running"),
              f"Sing-box: {e.tun_active!r}")
        check(not [i for i in cfg["inbounds"] if i["tag"] == "tun-in"], "с sing-box в ядре не должно быть адаптера")
        with open(e.tun_paths.singbox_config, encoding="utf-8") as f:
            sb = json.load(f)
        t = sb["inbounds"][0]
        check(t["type"] == "tun" and t["auto_route"] and t["strict_route"]
              and t.get("stack") == ("gvisor" if tun.version_tuple(e.tun_paths.version("singbox")) < tun.SINGBOX_OWN_STACK
                                     else None), f"адаптер sing-box: {t}")
        check(sb["outbounds"][0]["server_port"] == e.ports["socks"], "sing-box должен вести всё в Xray")
        check(any("xray.exe" in r.get("process_name", []) for r in sb["route"]["rules"]),
              "трафик самого Xray должен идти мимо адаптера, иначе петля")
        check(sb["dns"]["servers"][0]["type"] == "https" and cfg["dns"]["servers"][1].startswith("https://"),
              "шифрование DNS должно включаться и в sing-box, и в ядре")
        check(e.admin.status("tun").get("running") and e.byedpi.bind_ip == "", "sing-box должен работать через помощника")

        # tun2proxy
        e.settings["tun_engine"] = "tun2proxy"
        e.reconnect()
        with open(e.tun_paths.tun2proxy + ".args", encoding="utf-8") as f:
            args = f.read()
        check(e.tun_active == "tun2proxy" and f"socks5://127.0.0.1:{e.ports['socks']}" in args and "--setup" in args,
              f"tun2proxy: {e.tun_active!r} {args}")

        # движок не запустился → программа работает через прокси и показывает «!»
        _write_tool(e.tun_paths.singbox, FAKE_TOOL_FAIL)
        e.settings["tun_engine"] = "singbox"
        e.reconnect()
        check(e.connected and e.tun_active == "" and any(p["key"] == "tun" for p in e.problems_list()),
              f"при сбое TUN нужно подключиться без него и предупредить: {e.tun_active!r}")
        check("access denied" in e.tun_error, f"причина сбоя TUN: {e.tun_error!r}")

        # Авто: Xray TUN и sing-box не работают → tun2proxy
        fail_xray["on"] = True
        e.settings.update(tun_engine="auto", tun_engine_auto="")
        e.reconnect()
        check(e.tun_active == "tun2proxy" and e.settings["tun_engine_auto"] == "tun2proxy"
              and not any(p["key"] == "tun" for p in e.problems_list()), f"Авто должен найти рабочий движок: {e.tun_active!r}")
        fail_xray["on"] = False

        st = e.state()["tun"]
        check(st["enabled"] and st["active"] == "tun2proxy", "в состоянии для интерфейса нет режима TUN")

        e.disconnect()
        check(not e.tun_active and not e.admin.status("tun").get("running"), "при отключении TUN должен выключаться")

        # помощник с правами администратора не запускает лишнего
        bad = [("xray", ["run", "-c", "/etc/passwd"]), ("xray", ["version"]), ("winws", ["--debug=@/tmp/x"]),
               ("tun2proxy", ["--proxy", "socks5://127.0.0.1:1", "--admin-command", "calc"]),
               ("tun2proxy", ["--proxy", "socks5://10.0.0.1:1080"])]
        for kind, a in bad:
            r = e.admin.call({"cmd": "start", "name": "x", "kind": kind, "exe": e.admin.allowed[kind], "args": a,
                              "cwd": tmp})
            check(not r.get("ok"), f"помощник должен отказать: {kind} {a}")
        evil = os.path.join(e.paths.data_dir, "evil.json")
        with open(evil, "w", encoding="utf-8") as f:
            json.dump({"log": {"access": "/etc/cron.d/x"}}, f)
        r = e.admin.call({"cmd": "start", "name": "x", "kind": "xray", "exe": e.paths.xray, "args": ["run", "-c", evil],
                          "cwd": tmp})
        check(not r.get("ok"), "помощник не должен давать ядру писать журнал вне папки программы")
        r = e.admin.call({"cmd": "start", "name": "x", "kind": "xray", "exe": "/bin/sh", "args": [], "cwd": tmp})
        check(not r.get("ok"), "помощник должен запускать только известные файлы")

        # 1.31: блокировки рекламы нет — ни правила, ни выхода «adblock»
        rules = routing.build_rules("smart", "", "", "", use_geo=True)
        check(not any("geosite:category-ads-all" in r.get("domain", []) or _ot(r) == "adblock" for r in rules),
              "правил рекламы нет")
    finally:
        tun.ElevatedXray.start, tun.ElevatedXray.stop, tun.ElevatedXray.alive, tun.ipv6_available = orig
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


@case("Маскировка: сервер, который режет провайдер, оживает и запоминается")
def t_mask():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.add_servers("vless://33333333-3333-3333-3333-333333333333@dpiblocked.example:443?security=reality&pbk=K"
                      "&sni=a.com&type=tcp#Blocked")
        blocked = next(s for s in e.servers if s.endpoint.startswith("dpiblocked"))
        e.settings["mask_auto"] = False
        e.test_all()
        check(not blocked.result.get("ok"), "без маскировки такой сервер не должен работать")
        e.settings["mask_auto"] = True
        e.test_all()
        check(blocked.result.get("ok") and blocked.result.get("mask"), f"маскировка должна оживить сервер: {blocked.result}")
        fast = next(s for s in e.servers if s.endpoint.startswith("fast"))
        check(not fast.result.get("mask"), "рабочему серверу маскировка не нужна")
        e.connect(blocked)
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        obs = {o["tag"]: o for o in cfg["outbounds"]}
        check(obs["proxy"]["streamSettings"]["sockopt"]["dialerProxy"] == "mask@proxy"
              and obs["mask@proxy"]["settings"]["fragment"]["packets"] == "tlshello", "маскировка в настройках ядра")
        check(e._proxy_tags == ["proxy", "mask@proxy"], f"теги для горячей замены: {e._proxy_tags}")
        check(e._hot_swap(fast) and e._proxy_tags == ["proxy"], "горячая замена с маскированного сервера")
        new = xray.mask_outbounds(xray.tagged_outbounds(blocked, "proxy"), "26.10.31")
        check(len(new) == 1 and new[0]["streamSettings"]["finalmask"]["tcp"][0]["type"] == "fragment",
              "в новых версиях ядра маскировка — через finalmask")
        check(any(x.get("mask") for x in e.state()["servers"] if x["key"] == blocked.key), "интерфейс должен видеть метку")
    finally:
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


@case("Мультисервер: сервис, закрытый на основном сервере, идёт через другой")
def t_multi():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_services, old_check = services.SERVICES, services.check_service
    try:
        services.SERVICES = [
            {"name": "ChatGPT", "urls": ["https://api.openai.com/v1/models"], "region": True,
             "domains": ["openai.com", "chatgpt.com"]},
            {"name": "Google", "urls": ["https://www.google.com/generate_204"], "domains": ["google.com"]},
            {"name": "Telegram", "urls": ["https://api.telegram.org/"], "domains": ["telegram.org"]},
        ]
        # ChatGPT открывается только через «медленный» сервер (например, он в другой стране)
        engmod.services.check_service = lambda svc, port: {"state": "ok" if BEHAVIOR.get(port) == "slow" else "region"}
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        fast = next(s for s in e.servers if s.endpoint.startswith("fast"))
        slow = next(s for s in e.servers if s.endpoint.startswith("slow"))
        e.connect(fast)
        bad = {"ChatGPT": {"vpn": {"state": "region"}}, "Google": {"vpn": {"state": "ok"}}}
        m = e.multi_check(bad)
        check(m == {"ChatGPT": slow.key}, f"ChatGPT должен пойти через другой сервер: {m}")
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        ob = [o for o in cfg["outbounds"] if o["tag"] == "multi0"]
        rule = [r for r in cfg["routing"]["rules"] if "domain:openai.com" in r.get("domain", [])]
        check(ob and ob[0]["settings"]["vnext"][0]["address"].startswith("slow") and rule
              and _ot(rule[0]) == "multi0", "в ядре должен появиться второй сервер для ChatGPT")
        st = e.state()["multi"]
        check(st["map"] and st["map"][0]["service"] == "ChatGPT", "интерфейс должен видеть, что куда идёт")
        check(e._proxy_tags == ["proxy"], "дополнительный сервер не должен мешать горячей замене")
        # ChatGPT заработал на основном — отдельный сервер больше не нужен
        m = e.multi_check({"ChatGPT": {"vpn": {"state": "ok"}}})
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        check(m == {} and not [o for o in cfg["outbounds"] if o["tag"].startswith("multi")], "лишний сервер нужно убрать")
        e.settings["multi_enabled"] = False
        check(e.multi_check(bad) == {}, "выключенный Мультисервер ничего не делает")
        # 1.36: Telegram-путь — Telegram (сайты и сети по IP) через тот сервер, где он отвечает быстрее
        e.settings["multi_enabled"] = True
        old_probe = engmod.services.tg_probe
        try:
            engmod.services.tg_probe = lambda port: 50.0 if BEHAVIOR.get(port) == "slow" else 400.0
            check(e.tg_check(force=True) and e.settings["tg_server"] == slow.key, "Telegram быстрее через другой сервер — выбран он")
            e.reconnect()
            with open(e.paths.run_config, encoding="utf-8") as f:
                cfg = json.load(f)
            rules_ = cfg["routing"]["rules"]
            ip_rule = next((r for r in rules_ if "149.154.160.0/20" in (r.get("ip") or [])), None)
            dom_rule = next((r for r in rules_ if "domain:telegram.org" in (r.get("domain") or [])), None)
            tag = _ot(ip_rule) if ip_rule else ""
            ob = [o for o in cfg["outbounds"] if o["tag"] == tag]
            check(tag.startswith("multi") and dom_rule and _ot(dom_rule) == tag and ob
                  and ob[0]["settings"]["vnext"][0]["address"].startswith("slow"),
                  f"в ядре: сайты и сети Telegram по IP — через этот сервер ({tag})")
            check(e.state()["tg"]["server"] and not e.tg_check(), "интерфейс видит сервер Telegram-пути; повтор — не раньше чем через 3 часа")
            engmod.services.tg_probe = lambda port: 300.0 if BEHAVIOR.get(port) == "slow" else 320.0
            check(e.tg_check(force=True) and e.settings["tg_server"] == "", "разница меньше 20 % — Telegram через основной")
            e.settings["tg_route"] = False
            e.settings["tg_server"] = slow.key
            check(not e.tg_check(force=True) and not e._tg_target(fast, e.proc.exe), "выключенный Telegram-путь ничего не делает")
        finally:
            engmod.services.tg_probe = old_probe
            e.settings["tg_route"], e.settings["tg_server"] = True, ""
    finally:
        services.SERVICES, engmod.services.check_service = old_services, old_check
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


@case("Свои маршруты: сервис или сайт → другой сервер, свой прокси, обход замедления")
def t_routes():
    from pult import proxies
    good = {
        "socks5://u:p%40ss@1.2.3.4:1080": ("socks", False, "1.2.3.4", 1080, "u", "p@ss", True),
        "http://user:pw@Proxy.Example.com:8080/": ("http", False, "proxy.example.com", 8080, "user", "pw", True),
        "https://u:p@px.example:443": ("http", True, "px.example", 443, "u", "p", True),
        "1.2.3.4:5000:login:pa:ss": ("socks", False, "1.2.3.4", 5000, "login", "pa:ss", False),
        "login:pass:5.6.7.8:3128": ("socks", False, "5.6.7.8", 3128, "login", "pass", False),
        "login:pass@[2001:db8::1]:1080": ("socks", False, "2001:db8::1", 1080, "login", "pass", False),
        "9.9.9.9:1080": ("socks", False, "9.9.9.9", 1080, "", "", False),
        "socks5://1.2.3.4:1080:u:p": ("socks", False, "1.2.3.4", 1080, "u", "p", True),
    }
    for raw, want in good.items():
        p = proxies.parse(raw)
        got = (p["type"], p["tls"], p["host"], p["port"], p["user"], p["pass"], p["type_known"])
        check(got == want, f"прокси {raw}: {got}")
    check(proxies.parse("9.9.9.9:8080", "http")["type"] == "http", "тип из списка для адреса без схемы")
    for bad in ("", "vless://x@h.example:443", "ftp://h.example:21", "1.2.3.4", "h o s t:1", "1.2.3.4:99999",
                "just-text", "a:b:c"):
        try:
            proxies.parse(bad)
            check(False, f"прокси «{bad}» должен быть отклонён")
        except proxies.ProxyError:
            pass
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_exit, old_check = engmod.services.exit_info, engmod.services.check_service
    try:
        engmod.services.check_service = lambda svc, port: {"state": "ok"}
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        fast = next(s for s in e.servers if s.endpoint.startswith("fast"))
        slow = next(s for s in e.servers if s.endpoint.startswith("slow"))
        e.connect(fast)

        def run_cfg():
            with open(e.paths.run_config, encoding="utf-8") as f:
                return json.load(f)

        def rule_for(cfg, domain):
            return next((_ot(r) for r in cfg["routing"]["rules"] if domain in r.get("domain", [])), "")

        # сервис → другой сервер
        e.set_service_route("TikTok", f"server:{slow.key}")
        e.apply_routes()
        cfg = run_cfg()
        pin = [o for o in cfg["outbounds"] if o["tag"] == "pin0"]
        check(pin and pin[0]["settings"]["vnext"][0]["address"].startswith("slow"), "нет outbound выбранного сервера")
        check(rule_for(cfg, "domain:tiktok.com") == "pin0", "TikTok должен идти через выбранный сервер")
        check(e._proxy_tags == ["proxy"], "свой сервер не должен мешать горячей замене")
        svc = next(x for x in e.state()["services"] if x["name"] == "TikTok")
        check(svc["choice"] == f"server:{slow.key}" and not svc["warn"], f"выбор в интерфейсе: {svc['choice']}")
        check(not e._hot_swap(slow), "к серверу привязан маршрут — нужна полная пересборка, а не горячая замена")
        # выбран основной сервер — отдельный outbound не нужен
        e.set_service_route("TikTok", f"server:{fast.key}")
        e.apply_routes()
        cfg = run_cfg()
        check(rule_for(cfg, "domain:tiktok.com") == "proxy" and not [o for o in cfg["outbounds"] if o["tag"] == "pin0"],
              "сервер совпал с основным — через основной")
        # свой прокси, по умолчанию через VPN
        p = e.add_proxy("socks5://user:secret-pass@198.51.100.7:1080", "Резидент")
        wait_idle(e)
        check(p["chain"] and "pass" not in json.dumps(p), "в интерфейс не должен уходить пароль")
        p = e.check_proxy(p["id"])
        check(p["check"].get("ok") and p["check"].get("loc") == "NL" and p["type"] == "socks", f"проверка прокси: {p}")
        e.set_service_route("TikTok", f"custom:{p['id']}")
        e.apply_routes()
        cfg = run_cfg()
        ob = next((o for o in cfg["outbounds"] if o["tag"] == "custom0"), None)
        check(ob and ob["protocol"] == "socks" and ob["settings"]["servers"][0]["address"] == "198.51.100.7"
              and ob["settings"]["servers"][0]["users"][0]["pass"] == "secret-pass", "outbound своего прокси")
        check(ob["streamSettings"]["sockopt"]["dialerProxy"] == "proxy", "прокси по умолчанию — через основной VPN")
        check(rule_for(cfg, "domain:tiktok.com") == "block"
              and next(r for r in cfg["routing"]["rules"] if "domain:tiktok.com" in r.get("domain", []))
              .get("network") == "udp", "QUIC через свой прокси блокируется — приложения переходят на TCP")
        tcp = [_ot(r) for r in cfg["routing"]["rules"]
               if "domain:tiktokcdn.com" in r.get("domain", []) and not r.get("network")]
        check(tcp == ["custom0"], "TikTok должен идти через свой прокси")
        check(e.update_proxy(p["id"], chain=False), "смена «через VPN» у используемого прокси требует переподключения")
        e.reconnect()
        ob = next(o for o in run_cfg()["outbounds"] if o["tag"] == "custom0")
        check("dialerProxy" not in json.dumps(ob), "без «через VPN» прокси подключается напрямую")
        # сайты: адрес из формы берётся как есть, из журнала — основной домен
        entry, dpi_changed = e.route_site("https://www.music.example.org/path", "dpi", main_domain=False)
        check(entry == "music.example.org" and dpi_changed, f"адрес сайта: {entry}")
        check("music.example.org" in e.dpi_domains(), "сайт с обходом должен попасть в список обхода")
        check(e.route_site("cdn.ads.example.net", "block")[0] == "example.net", "сайт из журнала → основной домен")
        check(e.settings["routes"]["site:example.net"] == {"via": "block"}, "блок сайта — свой маршрут")
        e.settings["proxy_list"] += "\nexample.net\nimg.example.net\nexample.com"
        e.route_site("example.net", f"server:{slow.key}")
        check(e.settings["routes"]["site:example.net"]["via"] == "server" and "example.net" not in e.settings["proxy_list"]
              and "example.com" in e.settings["proxy_list"], "новый выбор заменяет старый для сайта и его поддоменов")
        # правило поддомена важнее правила всего сайта, в каком порядке их ни добавляй
        e.route_site("shop.example.info", "direct", main_domain=False)
        e.route_site("example.info", "block", main_domain=False)
        check("site:shop.example.info" not in e.settings["routes"], "правило сайта убирает старые правила поддоменов")
        e.route_site("pay.example.info", "proxy", main_domain=False)
        e.reconnect()
        cfg = run_cfg()
        check(rule_for(cfg, "domain:music.example.org") == "direct", "обход выключен — сайт идёт напрямую")
        check(rule_for(cfg, "domain:example.net") == "pin0", "сайт через выбранный сервер")
        rules = [r.get("outboundTag") for r in cfg["routing"]["rules"] if r.get("domain")]
        check(rules.index("pin0") < rules.index("custom0"), "правила сайтов должны стоять раньше правил сервисов")
        doms = [d for r in cfg["routing"]["rules"] for d in r.get("domain", [])]
        check(doms.index("domain:pay.example.info") < doms.index("domain:example.info") < doms.index("domain:example.com"),
              "поддомен раньше сайта, свои сайты раньше списков")
        check(rule_for(cfg, "domain:pay.example.info") == "proxy" and rule_for(cfg, "domain:example.info") == "block",
              "маршруты сайта и поддомена")
        rs = e.routes_state()
        dpi_row = next(x for x in rs["sites"] if x["site"] == "music.example.org")
        check(dpi_row["value"] == "dpi" and dpi_row["warn"], "интерфейс должен предупредить, что обход выключен")
        e._add_to_list("proxy_list", ["music.example.org"])  # «Проверить сайт» и подобное — последнее слово за списком
        check("site:music.example.org" not in e.settings["routes"], "список заменяет свой маршрут сайта")
        check(e.reset_site("example.net") and "site:example.net" not in e.settings["routes"], "сброс правил сайта")
        for bad in ("bogus", "server:nope", "custom:nope"):
            try:
                e.set_service_route("TikTok", bad)
                check(False, f"неверный выбор «{bad}» должен быть отклонён")
            except RuntimeError:
                pass
        # автоматика не трогает сервисы с ручным выбором
        e.settings["multi_enabled"] = True
        m = e.multi_check({"TikTok": {"vpn": {"state": "region"}}})
        check("TikTok" not in m, "Мультисервер не должен перебивать ручной выбор")
        check(not e.autofix({"TikTok": {"current": {"state": "blocked"}, "vpn": {"state": "ok"}}}),
              "автоисправление не должно трогать ручной выбор")
        # секреты: пароль прокси не попадает в журнал, отчёт, состояние и файл переноса настроек
        blob = "\n".join(e.logs) + e.problem_report() + json.dumps(e.state(), ensure_ascii=False) + \
            json.dumps(e.export_settings(True, True), ensure_ascii=False)
        check("secret-pass" not in blob and "198.51.100.7" not in "\n".join(e.logs), "пароль или адрес прокси утёк")
        # удаление прокси возвращает сервисы к «как по умолчанию»
        check(e.remove_proxy(p["id"]) and "svc:TikTok" not in e.settings["routes"], "маршрут удалённого прокси")
        # тип не указан и SOCKS5 не подошёл — программа пробует HTTP и запоминает
        def exit_http_only(port):
            with open(e.paths.test_config, encoding="utf-8") as f:
                ob = json.load(f)["outbounds"][0]
            return {"ip": "203.0.113.9", "loc": "US", "error": ""} if ob["protocol"] == "http" else \
                {"ip": "", "loc": "", "error": "нет ответа"}
        engmod.services.exit_info = exit_http_only
        p2 = e.add_proxy("203.0.113.9:8080:u:p")
        wait_idle(e)
        p2 = e.check_proxy(p2["id"])
        check(p2["type"] == "http" and p2["check"]["ok"], f"тип прокси должен определиться сам: {p2}")
        try:
            e.add_proxy("http://u:p@203.0.113.9:8080")
            check(False, "повтор прокси должен быть отклонён")
        except RuntimeError:
            pass
    finally:
        engmod.services.exit_info, engmod.services.check_service = old_exit, old_check
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


@case("Проверка программы: свои прокси и маршруты, отчёт без ссылок, ключей, адресов и паролей")
def t_diagnostics():
    from pult import diagnostics
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_svc = engmod.services.check_service
    try:
        engmod.services.check_service = lambda svc, port: {"state": "ok"}
        e = make_engine(tmp)
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub?token=SECRET-TOKEN-42")
        wait_idle(e)
        p = e.add_proxy("socks5://alice:Very-Secret-Pw@198.51.100.77:1080", "Резидент")
        wait_idle(e)
        e.set_service_route("TikTok", f"custom:{p['id']}")
        e.route_site("example.info", "direct", main_domain=False)
        e.add_servers("# Дом\n" + AWG_CONF)  # AmneziaWG и TUIC: проверка не падает, ключи не попадают в отчёт
        e.add_servers("tuic://74444444-4444-4444-8444-444444444444:tuic-pass-9@tuic.example:443?sni=t.example#Tuic")
        wait_idle(e)
        e.settings.update(lan_user="lanuser1", lan_pass="lan-pass-77")
        fast = next(x for x in e.servers if x.endpoint.startswith("fast"))
        e.connect(fast)
        rep = diagnostics.run(e, include_selftest=False)
        text = rep["text"]
        titles = " | ".join(i["title"] for i in rep["items"])
        check("рекл" not in text.lower(), "о рекламе в отчёте ничего нет:\n" + titles)
        check("Свой прокси «Резидент»: работает, страна NL (используется в маршрутах)" in text, "проверен свой прокси:\n" + titles)
        check("Свои маршруты: 2, все в порядке" in text, "проверены свои маршруты:\n" + titles)
        check("Настройки: mode=" in text and "routes=2" in text and "own_proxies=1" in text, "в отчёте сводка настроек")
        check("Состояние: подключено" in text, "в отчёте состояние")
        for leak in ("SECRET-TOKEN-42", "fast.example", "slow.example", "11111111-1111", "198.51.100.77", "alice",
                     "Very-Secret-Pw", "lanuser1", "lan-pass-77", "127.0.0.1", os.path.expanduser("~"),
                     "cHJpdmF0ZWtleX", "awg.example", "awg://", "tuic.example", "74444444", "tuic-pass-9"):
            check(leak not in text, f"в отчёт попало: {leak}")
            check(leak not in json.dumps(rep["items"], ensure_ascii=False), f"в пункты проверки попало: {leak}")
        check(rep.get("file", "").startswith("vedomyj-check-") and os.path.isfile(rep["path"]), "отчёт сохранён в файл")
        with open(rep["path"], encoding="utf-8") as f:
            check(f.read() == text, "в файле тот же отчёт")
        check(e.settings["proxies"][0].get("check", {}).get("ok") is None, "проверка не меняет сохранённые данные прокси")
        # старые отчёты не копятся
        for i in range(12):
            with open(os.path.join(e.paths.reports_dir, f"vedomyj-check-20200101-0000{i:02d}.txt"), "w") as f:
                f.write("x")
        diagnostics.run(e, include_selftest=False)
        check(len(os.listdir(e.paths.reports_dir)) == 10, "хранятся только последние 10 отчётов")
        check(diagnostics.scrub("ip 10.1.2.3 и [2001:db8::1:2] vmess://abc 1b2c3d4e-0000-4000-8000-000000000001 в 20:10:23", set())
              == "ip <адрес> и <адрес> <ссылка> <ключ> в 20:10:23", "очистка адресов, ссылок и ключей")
        e.disconnect()
        wait_idle(e)
    finally:
        engmod.services.check_service = old_svc
        if e:
            e.shutdown()


@case("Белые списки: программа замечает их, переходит на подходящий сервер и возвращается")
def t_whitelist():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_probe = services.whitelist_probe
    mode = {"v": "open"}
    try:
        engmod.services.whitelist_probe = lambda port=None: mode["v"]
        e = make_engine(tmp)
        e.settings["autopilot"] = True
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.add_servers("vless://44444444-4444-4444-4444-444444444444@slow-wl.example:443?security=reality&pbk=K&sni=ya.ru"
                      "&type=tcp#Whitelist%20LTE")
        for name, want in (("🇷🇺 Обход белых списков", True), ("Белые списки МТС", True), ("Сервер БС", True),
                           ("Белград", False), ("Wildberries", False)):
            check(bool(e.WL_NAME.search(name)) == want, f"название сервера для белых списков: {name}")
        e.test_all()
        wl = next(s for s in e.servers if s.endpoint.startswith("slow-wl"))
        fast = next(s for s in e.servers if s.endpoint.startswith("fast"))
        check(e.is_wl_server(wl) and not e.is_wl_server(fast), "сервер для белых списков узнаётся по названию")
        e.connect(fast)
        # включились белые списки: обычные серверы недоступны
        mode["v"] = "whitelist"
        DEAD.update({"fast.example", "slow.example"})
        e.failover("сервер перестал отвечать")
        check(e.whitelist_mode and e.current.key == wl.key, f"при белых списках нужен подходящий сервер: {e.current.name}")
        check(any(p["key"] == "whitelist" for p in e.problems_list()), "нужно объяснить, что включены белые списки")
        check(e.state()["whitelist_mode"] and any(x["wl"] for x in e.state()["servers"]), "интерфейс должен это видеть")
        # белые списки отключились — возвращаемся к лучшему серверу
        mode["v"] = "open"
        DEAD.difference_update({"fast.example", "slow.example"})
        for _ in range(3):  # занята другая задача (на медленной машине бывает) — сторож пропускает ход, как и в программе
            wait_idle(e)
            e._whitelist_watch()
            wait_idle(e)
            if e.current.key != wl.key:
                break
        check(not e.whitelist_mode and not any(p["key"] == "whitelist" for p in e.problems_list()),
              "после белых списков предупреждение должно уйти")
        check(e.current.key != wl.key, f"нужно вернуться к лучшему обычному серверу: {e.current.name}")
        e.settings["whitelist_auto"] = False
        mode["v"] = "whitelist"
        check(not e._check_whitelist(), "выключенная функция ничего не проверяет")
    finally:
        engmod.services.whitelist_probe = old_probe
        DEAD.difference_update({"fast.example", "slow.example"})
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


@case("Работа в фоне и раздача по Wi-Fi: значок, автозапуск, сеть и её QR-код")
def t_background():
    check("--autostart" in autostart.command("/opt/pult"), "автозапуск должен запускать программу тихо, у часов")
    t = tray.Tray("x.ico", lambda: None, lambda: None, lambda: None, lambda k: k)
    t.update(True, "Enigma")
    t.balloon("a", "b")
    t.stop()
    check(sys.platform == "win32" or not t.ok, "не в Windows значок не создаётся и ничего не ломает")
    check(hotspot.wifi_qr_text("Pult-1234", "a;b:c") == r"WIFI:T:WPA;S:Pult-1234;P:a\;b\:c;;", "QR-код сети Wi-Fi")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        text = e.share_text("wifi")
        s = e.settings
        check(s["hotspot_ssid"].startswith("Pult-") and len(s["hotspot_pass"]) == 10 and s["hotspot_pass"] in text,
              "имя сети и пароль для раздачи придумываются сами")
        if sys.platform != "win32":
            try:
                e.hotspot_start()
                check(False, "не в Windows раздача должна давать понятную ошибку")
            except RuntimeError as exc:
                check("Windows" in str(exc), f"ошибка раздачи: {exc}")
            check(not e.state()["hotspot"]["on"] and e.state()["hotspot"]["error"], "состояние раздачи для интерфейса")
        check(e.settings["background"] is True, "работа в фоне по умолчанию включена")
    finally:
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


def _real_bash() -> str:
    """bash для проверки синтаксиса скриптов. В Windows «bash» из System32 — заглушка WSL (без Linux она не работает),
    поэтому там берётся bash из Git для Windows. Нет рабочего — проверка синтаксиса пропускается."""
    import subprocess as sp
    cands = []
    if sys.platform == "win32":
        for env in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
            if os.environ.get(env):
                cands.append(os.path.join(os.environ[env], "Git", "bin", "bash.exe"))
    found = shutil.which("bash")
    if found and not (sys.platform == "win32" and "system32" in found.lower()):
        cands.append(found)
    for exe in cands:
        try:
            r = sp.run([exe, "-c", "echo ok"], capture_output=True, timeout=20)
            if r.returncode == 0 and r.stdout.strip() == b"ok":
                return exe
        except (OSError, sp.SubprocessError):
            continue
    return ""


@case("Свой сервер: мост через российский сервер — ключ основного, маскировка под vk.com, российское — напрямую, белые списки")
def t_vps_bridge():
    import subprocess as sp
    good = ("vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@203.0.113.10:443?type=tcp&security=reality"
            "&pbk=cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4&fp=chrome&sni=www.microsoft.com&sid=0123456789abcdef"
            "&flow=xtls-rprx-vision#x")
    fwd = vps.parse_forward(good)
    check(fwd["address"] == "203.0.113.10" and fwd["flow"] == "xtls-rprx-vision" and fwd["sid"] == "0123456789abcdef",
          f"ключ основного сервера разобран: {fwd}")
    for bad in (good.replace("3f1c2a9e-1b2c-4d5e-8f90-1234567890ab", "$(reboot)-1b2c-4d5e-8f90-1234567890ab"),
                good.replace("203.0.113.10", "a;b"), good.replace("sid=0123456789abcdef", "sid=`id`"),
                good.replace("security=reality", "security=tls"), good.replace("type=tcp", "type=ws"),
                good.replace("sni=www.microsoft.com", "sni=$HOME")):
        try:
            vps.parse_forward(bad)
            check(False, f"опасная ссылка принята: {bad[:60]}")
        except vps.VpsError:
            pass
    body = vps.bridge_script(fwd)
    check("vk.com" in body and "PULT_RESULT:$UUID|$PUB|$SID|$XPATH" in body and "install-release.sh" in body,
          "скрипт моста — как основной, с маскировкой под vk.com")
    start = body.index("<<JSON\n") + 7
    raw = body[start:body.index("\nJSON\n", start)]
    for var, val in (("$UUID", "11111111-2222-4333-8444-555555555555"), ("$PRIV", "privkey"), ("$SID", "ab12"), ("$XPATH", "p4th")):
        raw = raw.replace(var, val)
    check("$" not in raw and "`" not in raw, "в настройках моста нет ничего, что выполнит оболочка")
    cfg = json.loads(raw)
    ab = next(o for o in cfg["outbounds"] if o["tag"] == "abroad")
    rules = cfg["routing"]["rules"]
    check(ab["settings"]["vnext"][0]["address"] == "203.0.113.10" and ab["streamSettings"]["realitySettings"]["publicKey"]
          == fwd["pbk"] and ab["settings"]["vnext"][0]["users"][0]["flow"] == "xtls-rprx-vision", "мост ведёт на основной сервер")
    check(rules[-1]["outboundTag"] == "abroad" and any(r.get("ip") == ["geoip:ru"] and r["outboundTag"] == "direct" for r in rules)
          and any("domain:ru" in (r.get("domain") or []) for r in rules) and rules[0]["outboundTag"] == "block",
          "российское — напрямую, локальная сеть — закрыта, остальное — за границу")
    check(cfg["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"] == ["vk.com"], "вход моста — под vk.com")
    if sys.platform != "win32" and shutil.which("bash"):  # в Windows bash — заглушка WSL, проверяем на Linux
        r = sp.run(["bash", "-n"], input=body, capture_output=True, text=True)
        check(r.returncode == 0, f"скрипт моста без ошибок синтаксиса bash: {r.stderr[:200]}")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig_start = vps.start
    scenario = {"lines": [], "bodies": []}

    def fake_start(host, port, user, script_path, out_path, hint="", body=None):
        scenario["bodies"].append((host, body))
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(scenario["lines"]) + "\n")
        return sp.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])

    try:
        engmod.vps.start = fake_start
        _ah = engmod.vps.askpass_helper  # 1.39.3: эти проверки — про окно ssh
        engmod.vps.askpass_helper = lambda d: ""
        e = make_engine(tmp)
        e.startup()
        scenario["lines"] = ["PULT_RESULT:3f1c2a9e-1b2c-4d5e-8f90-1234567890ab|cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4"
                             "|0123456789abcdef|a1b2c3d4e5f6"]
        e.vps_setup("203.0.113.10", 22, "root", "Germany")  # имена латиницей: проверка перевода журнала
        vid = e.vps_view()[0]["id"]
        scenario["lines"] = ["PULT_RESULT:9a9a9a9a-1b2c-4d5e-8f90-1234567890ab|cnUtcHVibGljLWtleS1mb3ItdGVzdGluZy1icmlkZ2V4"
                             "|fedcba9876543210|0a0b0c0d"]
        links_ = e.vps_bridge("198.51.100.5", 22, "root", vid, "Bridge WL")
        host, body2 = scenario["bodies"][-1]
        check(host == "198.51.100.5" and body2 and "203.0.113.10" in body2 and "vk.com" in body2, "мост ставится на российский сервер")
        check(all("sni=vk.com" in x and "@198.51.100.5:" in x for x in links_), f"ссылки моста: {links_}")
        mine = [s for s in e.servers if s.link in links_]
        check(len(mine) == 2 and all(e.is_wl_server(s) for s in mine), f"мост — сервер для белых списков: {[s.name for s in mine]}")
        view = {h["host"]: h for h in e.vps_view()}
        check(view["198.51.100.5"]["bridge_of"] == vid and not view["203.0.113.10"]["bridge_of"], "в окне видно, что это мост")
        e.settings["manual_links"] = [x for x in e.settings["manual_links"] if "203.0.113.10" not in x]
        e._rebuild_servers()
        try:
            e.vps_bridge("198.51.100.6", 22, "root", vid)
            check(False, "без ключа основного сервера мост не ставится")
        except RuntimeError as exc:
            check("ключ основного" in str(exc), str(exc))
    finally:
        engmod.vps.start = orig_start
        engmod.vps.askpass_helper = _ah
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Свой сервер: AmneziaWG 2.0 — маскировка своя у сервера, ключ устройства не уходит на сервер, устройство для роутера")
def t_vps_awg():
    import subprocess as sp
    from pult import warp
    for _ in range(200):
        p = vps.check_awg_params(vps.awg_params())
        rng = sorted(tuple(map(int, p[k].split("-"))) for k in ("H1", "H2", "H3", "H4"))
        check(rng[0][0] >= 5 and all(rng[i][1] < rng[i + 1][0] for i in range(3)) and p["S2"] != p["S1"] + 56
              and p["Jmin"] < p["Jmax"] <= 1280 and 4 <= p["S4"] <= 27, f"параметры AmneziaWG 2.0: {p}")
    params = vps.awg_params()
    priv, pub = warp.keypair()
    body = vps.awg_script(pub, 45123, params)
    check(pub in body and priv not in body and "ListenPort = 45123" in body and f"H1 = {params['H1']}" in body
          and "ppa:amnezia/ppa" in body and "PULT_RESULT:$SPUB|45123" in body, "скрипт AmneziaWG для сервера")
    codes = set(re.findall(r"fail (\w+)", vps.AWG_SCRIPT + vps.AWG_PEER_SCRIPT))
    check(codes and all(c in vps.ERRORS for c in codes), f"у каждой ошибки скрипта AmneziaWG есть понятный текст: {codes - set(vps.ERRORS)}")
    log_path = os.path.join(tempfile.mkdtemp(prefix="pult-selftest-"), "out.log")
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("PULT_STEP:awg\nPULT_LOG:E: Unable to locate package amneziawg\nPULT_ERROR:awg_build\n")
    check(vps.read_progress(log_path) == ("awg", "awg_build", ""), "строки журнала установки не мешают разбору ответа")
    for bad in (("$(reboot)aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=", 45123), (pub, 80), (pub, 70000)):
        try:
            vps.awg_script(bad[0], bad[1], params)
            check(False, f"плохой ключ или порт принят: {bad}")
        except (vps.VpsError, ValueError):
            pass
    for bad in (dict(params, H1="1-100"), dict(params, H2=params["H1"]), dict(params, S1="1;reboot")):
        try:
            vps.awg_script(pub, 45123, bad)
            check(False, "опасные параметры приняты")
        except (vps.VpsError, ValueError):
            pass
    if sys.platform != "win32" and shutil.which("bash"):
        for sc in (body, vps.awg_peer_script(pub)):
            r = sp.run(["bash", "-n"], input=sc, capture_output=True, text=True)
            check(r.returncode == 0, f"скрипт без ошибок синтаксиса bash: {r.stderr[:200]}")
    for bad in ("x|45123", f"{pub}|80", f"{pub}|45123|999", f"{pub}|45123|1|2"):
        try:
            vps.parse_awg_result(bad)
            check(False, f"непонятный ответ принят: {bad}")
        except vps.VpsError:
            pass
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig_start = vps.start
    scenario = {"lines": [], "bodies": []}
    _, spub = warp.keypair()

    def fake_start(host, port, user, script_path, out_path, hint="", body=None):
        scenario["bodies"].append(body)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(scenario["lines"]) + "\n")
        return sp.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])

    try:
        engmod.vps.start = fake_start
        _ah = engmod.vps.askpass_helper  # 1.39.3: эти проверки — про окно ssh
        engmod.vps.askpass_helper = lambda d: ""
        e = make_engine(tmp)
        e.startup()
        scenario["lines"] = ["PULT_RESULT:3f1c2a9e-1b2c-4d5e-8f90-1234567890ab|cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4"
                             "|0123456789abcdef|a1b2c3d4e5f6"]
        e.vps_setup("203.0.113.10", 22, "root", "Germany")
        vid = e.vps_view()[0]["id"]
        scenario["lines"] = ["PULT_STEP:awg", f"PULT_RESULT:{spub}|45123"]
        name = e.vps_awg(vid)
        srv = next(x for x in e.servers if x.name == name)
        conf = srv.awg_conf
        cpriv = re.search(r"PrivateKey = (\S+)", conf).group(1)
        sent = scenario["bodies"][-1]
        h = e.settings["vps_hosts"][0]
        check(srv.engine == "awg" and "Endpoint = 203.0.113.10:45123" in conf and f"PublicKey = {spub}" in conf
              and warp.public_of(cpriv) in sent and cpriv not in sent, "конфиг этого компьютера: на сервер ушёл только открытый ключ")
        check(all(f"{k} = {h['awg']['params'][k]}" in conf and f"{k} = {h['awg']['params'][k]}" in sent for k in ("S3", "S4", "H1", "H4")),
              "маскировка у сервера и устройства одна и та же")
        check("HeaderProtectionKey" in sent and "HeaderProtectionKey" not in conf
              and "HeaderProtectionKey" not in h["awg"]["params"], "1.39.1: сервер без 3.1 — у устройства нет ключа заголовков")
        check("awg showconf awg0" in sent and "sed -i '/^HeaderProtectionKey/d'" in sent, "сервер без 3.1 сам откатывается на 2.0")
        scenario["lines"] = ["PULT_STEP:awg", f"PULT_RESULT:{spub}|45123|2|3"]
        name3 = e.vps_awg(vid)
        conf3 = next(x for x in e.servers if x.name == name3).awg_conf
        sent3 = scenario["bodies"][-1]
        hpk = re.search(r"HeaderProtectionKey = (\S+)", conf3)
        check(hpk and f"HeaderProtectionKey = {hpk.group(1)}" in sent3 and links.awg_generation(conf3) == 3
              and e.settings["vps_hosts"][0]["awg"]["params"]["HeaderProtectionKey"] == hpk.group(1),
              "1.39.1: AmneziaWG 3.1 — общий ключ заголовков у сервера и устройства")
        check(links.awg_generation(conf) == 2, "конфиг 2.0 узнаётся")
        scenario["lines"] = ["PULT_STEP:awg", f"PULT_RESULT:{spub}|45123|2|2"]
        e.vps_awg(vid, compat=True)
        check("HeaderProtectionKey = " not in scenario["bodies"][-1], "«совместимость с роутерами» — сервер сразу 2.0")
        check(any("AmneziaWG 3.1 установлен" in ln for ln in e.logs), "в журнале — версия 3.1")
        check(e.vps_view()[0]["awg"] and not e.vps_view()[0]["awg_devices"], "окно видит AmneziaWG на сервере")
        scenario["lines"] = [f"PULT_RESULT:{spub}|45123|3"]
        dev = e.vps_awg_device(vid, "Router")
        dconf = e._vps_awg_dev(dev["id"])["conf"]
        check("Address = 10.66.66.3/32" in dconf and "PrivateKey" in dconf and "awg set awg0 peer" in scenario["bodies"][-1],
              "устройство для роутера — свой ключ и свой адрес")
        view = e.vps_view()[0]["awg_devices"]
        check(len(view) == 1 and "conf" not in view[0], "в окно — без ключа (конфиг — только по кнопке)")
        items = {i["id"]: i for i in e.share_items()}
        check(f"awgdev:{dev['id']}" in items and e.share_text(f"awgdev:{dev['id']}") == dconf, "QR-код конфига устройства")
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        check(ui.dispatch("vps_awg_conf", {"id": dev["id"]}) == dconf, "кнопка «Конфиг» в окне")
        text = "\n".join(e.logs)
        check(cpriv not in text and "PrivateKey" not in text, "ключи не попадают в журнал")
        scenario["lines"] = ["PULT_ERROR:awg_os"]
        try:
            e.vps_awg(vid)
            check(False, "ошибка на сервере должна дойти до человека")
        except RuntimeError as exc:
            check("Ubuntu" in str(exc), f"понятная причина: {exc}")
    finally:
        engmod.vps.start = orig_start
        engmod.vps.askpass_helper = _ah
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Свой протокол VEDOMYJ (эксперимент): шифрование VLESS + свой диалект у сервера, новый диалект одной кнопкой")
def t_vps_proto():
    import subprocess as sp
    from pult import dialect, engine as engmod, protect, settings as settings_mod
    seen = set()
    for _ in range(30):
        d = dialect.make()
        check(dialect.check(d) == d, f"диалект проходит проверку: {d}")
        seen.add(dialect.request(d))
        req, resp = dialect.request(d), dialect.response(d)
        check(req.startswith("GET /") and req.endswith("\r\n\r\n") and f"Host: {d['host']}" in req
              and resp.startswith("HTTP/1.1 200 OK\r\n"), "приветствие — обычный HTTP-запрос и ответ")
    check(len(seen) >= 25, f"диалекты разные у разных серверов: {len(seen)} из 30")
    good = dialect.make()
    for key, bad in (("host", "a.b.c;reboot"), ("path", "/x y"), ("ua", "x\r\nEvil: 1"), ("query", "a=$(id)"),
                     ("server", "nginx\r\n"), ("ctype", "text/html\n"), ("padMin", 50), ("padMax", -1)):
        try:
            dialect.check(dict(good, **{key: bad}))
            check(False, f"опасный диалект принят: {key}={bad!r}")
        except ValueError:
            pass
    for key, bad in (("rtpPt", 95), ("rtpPt", True), ("hop", 20500), ("hop", 40000), ("encPad", "50-1-2.1-0-1"),
                     ("encPad", "100-1-2;id"), ("xpad", "1-2-3"), ("ssrcC", "zz000000")):
        try:
            dialect.check(dict(good, **{key: bad}), full=True)
            check(False, f"опасный диалект 1.28 принят: {key}={bad!r}")
        except ValueError:
            pass
    old26 = {k: good[k] for k in ("path", "query", "host", "ua", "server", "ctype", "padMin", "padMax")}
    check(dialect.check(old26) == old26, "диалект 1.26 (без полей вариантов HTTP и UDP) по-прежнему подходит для TCP")
    try:
        dialect.check(old26, full=True)
        check(False, "для трёх вариантов нужны все поля диалекта")
    except ValueError:
        pass
    uid, pw = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab", vps.xdns_password()
    body = vps.proto_script(good, uid, pw)
    cfg = json.loads(body.split("<<'JSON'\n", 1)[1].split("\nJSON\n", 1)[0])
    ib, ibh, ibu, ibs, ibq = cfg["inbounds"]
    tcp = ib["streamSettings"]["finalmask"]["tcp"]
    check(ib["port"] == "__PORT__" and ib["settings"]["decryption"] == "__DEC__" and ib["streamSettings"]["network"] == "raw"
          and [x["type"] for x in tcp] == ["sudoku", "header-custom"] and tcp[0]["settings"]["password"] == pw
          and tcp[0]["settings"]["ascii"] == "prefer_ascii",
          "сервер, TCP: шифрование VLESS (ключ создаёт сервер), внутри sudoku «текст», снаружи HTTP-приветствие")
    xs = ibh["streamSettings"]
    check(ibh["port"] == "__PORT2__" and ibh["settings"]["decryption"] == "__DEC__" and xs["network"] == "xhttp"
          and xs["xhttpSettings"] == {"path": good["path"], "host": good["host"], "mode": "auto", "xPaddingBytes": good["xpad"]}
          and "security" not in xs, "сервер, HTTP: XHTTP со своим путём, сайтом и паддингом диалекта")
    us = ibu["streamSettings"]
    udp = us["finalmask"]["udp"]
    check(ibu["port"] == "__UPORT__" and ibu["settings"]["decryption"] == "__DEC__" and us["network"] == "kcp"
          and us["kcpSettings"] == dialect.KCP_SERVER and [x["type"] for x in udp] == ["mkcp-legacy", "header-custom"]
          and udp[0]["settings"] == {"header": "", "value": pw}
          and udp[1]["settings"]["server"][0] == {"type": "hex", "packet": f"80{good['rtpPt']:02x}"}
          and udp[1]["settings"]["server"][2] == {"type": "hex", "packet": good["ssrcS"]},
          "сервер, UDP: mKCP с шифрованием пакетов, снаружи заголовок RTP (видеозвонок) со своим SSRC")
    cert = {"certificateFile": "/usr/local/etc/xray-proto/cert.pem", "keyFile": "/usr/local/etc/xray-proto/key.pem"}
    sst = ibs["streamSettings"]
    check(ibs["port"] == "__PORT3__" and ibs["settings"]["decryption"] == "none" and sst["network"] == "xhttp"
          and sst["security"] == "tls" and sst["tlsSettings"] == {"alpn": ["h2", "http/1.1"], "certificates": [cert]}
          and sst["xhttpSettings"] == xs["xhttpSettings"],
          "сервер, HTTPS (1.36): XHTTP со своим путём и паддингом по TLS, сертификат — свой самоподписанный")
    sq = ibq["streamSettings"]
    fq = sq["finalmask"]["udp"]
    check(ibq["port"] == "__UPORT2__" and ibq["protocol"] == "hysteria" and ibq["settings"] == {"version": 2, "clients": [{"auth": pw}]}
          and sq["network"] == "hysteria" and sq["tlsSettings"] == {"alpn": ["h3"], "certificates": [cert]}
          and [x["type"] for x in fq] == ["salamander", "header-custom"] and fq[0]["settings"] == {"password": pw}
          and fq[1]["settings"]["server"][2] == {"type": "hex", "packet": good["ssrcS"]},
          "сервер, QUIC (1.36): Hysteria2 поверх Salamander, снаружи заголовок RTP")
    check("vedomyj-proto" in body and "/usr/local/etc/xray/config.json" not in body and "CAP_NET_BIND_SERVICE" in body
          and "for p in 80 8080 8880 2052 2082 2086 2095" in body and "for p in 3478 3479 3480 3481 5349 19302 19303 19304"
          in body and "chmod 640" in body and "vedomyj-proto-nat" in body and f"h={good['hop']};" in body
          and f".random.\\1.{good['encPad']}.\\2/" in body and "for p in 8443 2053 2083 2087 2096 9443" in body
          and f'-subj "/CN={good["host"]}"' in body and "99-vedomyj-proto.conf" in body,
          "отдельная служба, свободные порты HTTP и UDP, свой блок прыжков, случайный вид шифрования с паддингом")
    check({"type": "field", "ip": ["geoip:private"], "outboundTag": "block"} in cfg["routing"]["rules"],
          "через протокол не попасть во внутреннюю сеть сервера")
    codes = set(re.findall(r"fail (\w+)", vps.PROTO_SCRIPT))
    check(codes and all(c in vps.ERRORS for c in codes), f"у каждой ошибки скрипта есть понятный текст: {codes - set(vps.ERRORS)}")
    if sys.platform != "win32" and shutil.which("bash"):
        r = sp.run(["bash", "-n"], input=body, capture_output=True, text=True)
        check(r.returncode == 0, f"скрипт без ошибок синтаксиса bash: {r.stderr[:200]}")
        _proto_script_run(good, uid, pw)
    for args in ((good, "x;reboot", pw), (good, uid, "$(reboot)aaaaaaaaaaaa"), (dict(good, host="x;y"), uid, pw),
                 (dict(good, hop=20001), uid, pw), (old26, uid, pw)):
        try:
            vps.proto_script(*args)
            check(False, f"опасные параметры приняты: {args[1:]}")
        except vps.VpsError:
            pass
    enc = f"mlkem768x25519plus.random.0rtt.{good['encPad']}.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf"
    res = vps.parse_proto_result(f"8080|8880|3478|{good['hop']}|26.11.9|{enc}")
    check(res == {"tcp": 8080, "http": 8880, "udp": 3478, "hop": good["hop"], "ver": "26.11.9", "enc": enc, "https": 0,
                  "quic": 0, "pin": ""}, "ответ сервера 1.28–1.35")
    check(vps.parse_proto_result(f"80|26.11.9|{enc}") == {"tcp": 80, "http": 0, "udp": 0, "hop": 0, "ver": "26.11.9", "enc": enc,
                                                           "https": 0, "quic": 0, "pin": ""},
          "ответ сервера 1.26 — только вариант TCP")
    pin = "0123456789abcdef" * 4
    res36 = vps.parse_proto_result(f"8080|8880|3478|{good['hop']}|26.11.9|{enc}|8443|3479|{pin}")
    check(res36 == dict(res, https=8443, quic=3479, pin=pin), "ответ сервера 1.36: ещё HTTPS, QUIC и отпечаток сертификата")
    for bad in ("80|26.11.9", f"22|26.11.9|{enc}", f"80|x|{enc}", f"80|26.11.9|{enc};id", f"80|80|3478|0|26.11.9|{enc}",
                f"80|8080|53|0|26.11.9|{enc}", f"80|8080|3478|20500|26.11.9|{enc}", f"80|8080|3478|0|26.11.9|{enc} x",
                f"80|8080|3478|0|26.11.9|{enc}|80|3479|{pin}", f"80|8080|3478|0|26.11.9|{enc}|8443|3478|{pin}",
                f"80|8080|3478|0|26.11.9|{enc}|8443|3479|{pin[:-1]}Z", f"80|26.11.9|{enc}|8443|3479|{pin}"):
        try:
            vps.parse_proto_result(bad)
            check(False, f"непонятный ответ принят: {bad}")
        except vps.VpsError:
            pass
    made = vps.make_proto_links("203.0.113.10", dict(res, tcp=80), uid, good, pw, "VPS · Свой протокол")
    check([k for k, _l in made] == ["tcp", "http", "udp"], "три варианта — три ссылки")
    link = made[0][1]
    srv = links.parse_link(link)
    ss = srv.outbound["streamSettings"]
    check(srv.outbound["settings"]["vnext"][0]["users"][0]["encryption"] == enc and ss["network"] == "tcp"
          and not srv.insecure and srv.supported and dialect.kind(srv) == "tcp" and ss["finalmask"] == dialect.mask(good, pw),
          "ссылка TCP: шифрование VLESS, диалект целиком в маскировке — QR на телефон переносит всё")
    sh_ = links.parse_link(made[1][1])
    ssh = sh_.outbound["streamSettings"]
    check(dialect.kind(sh_) == "http" and sh_.name == "VPS · Свой протокол HTTP" and ssh["security"] == "none"
          and ssh["xhttpSettings"] == {"path": good["path"], "host": good["host"], "mode": "packet-up",
                                       "extra": {"xPaddingBytes": good["xpad"]}}
          and sh_.outbound["settings"]["vnext"][0]["port"] == 8880 and sh_.supported and "finalmask" not in ssh,
          "ссылка HTTP: XHTTP (много коротких запросов), путь, сайт и паддинг — как ждёт сервер")
    su = links.parse_link(made[2][1])
    ssu = su.outbound["streamSettings"]
    fu = ssu["finalmask"]["udp"]
    check(dialect.kind(su) == "udp" and su.name == "VPS · Свой протокол UDP" and ssu["kcpSettings"] == dialect.KCP
          and [x["type"] for x in fu] == ["mkcp-legacy", "noise", "header-custom", "udphop"]
          and fu[3]["settings"] == {"mode": "perconnremote", "remoteIPs": ["203.0.113.10"],
                                    "remotePorts": f"{good['hop']}-{good['hop'] + 999}"}
          and fu[2]["settings"]["client"][2] == {"type": "hex", "packet": good["ssrcC"]}
          and su.outbound["settings"]["vnext"][0]["port"] == 3478 and su.supported,
          "ссылка UDP: mKCP под видом RTP, «шум», каждое соединение — на свой порт из блока прыжков")
    nohop = links.parse_link(vps.make_proto_links("vpn.example.org", res, uid, good, pw, "X")[2][1])
    check([x["type"] for x in nohop.outbound["streamSettings"]["finalmask"]["udp"]] == ["mkcp-legacy", "noise", "header-custom"]
          and links.parse_link(vps.make_proto_links("203.0.113.10", dict(res, hop=0), uid, good, pw, "X")[2][1])
          .outbound["streamSettings"]["finalmask"]["udp"][-1]["type"] == "header-custom",
          "без прыжков, если сервер задан именем (ядру нужен IP) или сервер их не поставил")
    made36 = vps.make_proto_links("203.0.113.10", res36, uid, good, pw, "VPS · Свой протокол")
    check([k for k, _l in made36] == ["tcp", "http", "udp", "https", "quic"], "пять вариантов — пять ссылок")
    hs = links.parse_link(made36[3][1])
    hss = hs.outbound["streamSettings"]
    check(dialect.kind(hs) == "https" and hs.name == "VPS · Свой протокол HTTPS" and hss["security"] == "tls"
          and hss["tlsSettings"]["pinnedPeerCertSha256"] == pin and hss["tlsSettings"]["serverName"] == good["host"]
          and hss["tlsSettings"]["alpn"] == ["h2"] and hss["xhttpSettings"]["mode"] == "stream-one"
          and hss["xhttpSettings"]["extra"] == {"xPaddingBytes": good["xpad"]}
          and hs.outbound["settings"]["vnext"][0]["users"][0]["encryption"] == "none"
          and not hs.insecure and not getattr(hs, "tls_unverified", False) and hs.supported,
          "ссылка HTTPS: одним потоком по TLS, сертификат закреплён отпечатком — без «небезопасного режима»")
    qs = links.parse_link(made36[4][1])
    qss = qs.outbound["streamSettings"]
    check(dialect.kind(qs) == "quic" and qs.name == "VPS · Свой протокол QUIC" and qs.engine == "xray"
          and qss["tlsSettings"]["pinnedPeerCertSha256"] == pin and qss["hysteriaSettings"]["auth"] == pw
          and qss["finalmask"] == dialect.quic_mask(good, pw) and qs.supported and dialect.is_vproto(qs),
          "ссылка QUIC: Hysteria2 во встроенном ядре, Salamander и RTP из ссылки, сертификат закреплён")
    check(xray.proxy_outbounds(qs, "proxy", False, "26.9.30") == [{"tag": "proxy", "protocol": "blackhole"}],
          "QUIC у старого ядра — заглушка")
    old_link = links.parse_link(vps.make_proto_link("203.0.113.10", 80, uid, enc, old26, pw, "VPS 1.26"))
    check(dialect.kind(old_link) == "tcp", "ссылка 1.26 — по-прежнему свой протокол (TCP)")
    for other in ("vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@203.0.113.10:443?type=xhttp&security=reality&pbk=abc"
                  "&sni=a.ru&path=%2Fx#R", "vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@203.0.113.10:80?type=kcp#K"):
        check(not dialect.is_vproto(links.parse_link(other)), f"обычный сервер не принят за свой протокол: {other[-1]}")
    check(xray.needs_new_core(srv, "26.9.30") and not xray.needs_new_core(srv, "26.11.9")
          and xray.proxy_outbounds(srv, "proxy", False, "26.9.30") == [{"tag": "proxy", "protocol": "blackhole"}]
          and xray.proxy_outbounds(su, "proxy", False, "26.9.30") == [{"tag": "proxy", "protocol": "blackhole"}]
          and xray.needs_new_core(sh_, "26.9.30"), "у старого ядра — заглушка и подсказка обновить")
    obs = xray.proxy_outbounds(srv, "proxy", False, "26.11.9")
    check(xray.mask_outbounds([dict(o) for o in obs], "26.11.9")[0]["streamSettings"]["finalmask"] == dialect.mask(good, pw),
          "дробление первого пакета не трогает свой диалект сервера")
    obs = xray.proxy_outbounds(su, "proxy", False, "26.11.9")
    check(xray.mask_outbounds([dict(o) for o in obs], "26.11.9")[0]["streamSettings"]["finalmask"] == ssu["finalmask"],
          "и маскировку варианта UDP")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig_start = vps.start
    scenario = {"lines": [], "bodies": []}

    def fake_start(host, port, user, script_path, out_path, hint="", body=None):
        scenario["bodies"].append(body)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(scenario["lines"]) + "\n")
        return sp.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])

    try:
        engmod.vps.start = fake_start
        _ah = engmod.vps.askpass_helper  # 1.39.3: эти проверки — про окно ssh
        engmod.vps.askpass_helper = lambda d: ""
        e = make_engine(tmp)
        e.startup()
        scenario["lines"] = ["PULT_RESULT:3f1c2a9e-1b2c-4d5e-8f90-1234567890ab|cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4"
                             "|0123456789abcdef|a1b2c3d4e5f6"]
        e.vps_setup("203.0.113.10", 22, "root", "Germany")
        vid = e.vps_view()[0]["id"]
        try:
            e.vps_proto(vid)
            check(False, "эксперимент выключен — установка не должна идти")
        except RuntimeError:
            pass
        check(protect.PRO_KEYS.count("exp_proto") == 1 and settings_mod.DEFAULTS["exp_proto"] is False,
              "эксперимент выключен по умолчанию и есть в профессиональных настройках")
        e.settings["exp_proto"] = True
        scenario["lines"] = ["PULT_STEP:proto", f"PULT_RESULT:8080|8880|3478|21000|26.11.9|{enc}"]
        name = e.vps_proto(vid)
        trio = [next(x for x in e.servers if x.name == name + suf) for suf in ("", " HTTP", " UDP")]
        srv = trio[0]
        upw = srv.outbound["streamSettings"]["finalmask"]["tcp"][0]["settings"]["password"]
        v = srv.outbound["settings"]["vnext"][0]
        check(dialect.is_vproto(srv) and upw in scenario["bodies"][-1] and v["port"] == 8080 and v["address"] == "203.0.113.10"
              and e.vps_view()[0]["proto"] == 8080, "сервер добавлен на порту, который выбрал сервер; пароль у них один")
        check([dialect.kind(x) for x in trio] == ["tcp", "http", "udp"]
              and [x.outbound["settings"]["vnext"][0]["port"] for x in trio] == [8080, 8880, 3478]
              and trio[2].outbound["streamSettings"]["finalmask"]["udp"][0]["settings"]["value"] == upw
              and e.vps_view()[0]["proto_ports"] == {"http": 8880, "udp": 3478, "hop": 21000, "https": 0, "quic": 0},
              "добавлены все три варианта на портах сервера (TCP, HTTP, UDP + прыжки)")
        check(all(e.server_info(x)["protocol"] == dialect.LABEL for x in trio), "в списке подписаны VEDOMYJ")
        check(all(x in e.pool() for x in trio), "эксперимент включён — «Авто» пробует все три варианта")
        # блокировка как у ТСПУ: TCP-соединения замирают после ~25 пакетов — проверка «16 КБ» опускает TCP и HTTP,
        # «Авто» берёт UDP, хотя пинг у него хуже
        for x in e.servers:
            x.result = {"ok": False, "ping_ms": None, "ts": time.time(), "error": "нет ответа"}
        for x, ping in zip(trio, (40, 50, 90)):
            x.result = {"ok": True, "ping_ms": ping, "ts": time.time()}
        old_probe = tester.probe_data
        try:
            tester.probe_data = lambda paths, servers, stop_event=None, exe=None, mask=None: [
                {"ok": dialect.kind(x) == "udp", "bytes": 70000 if dialect.kind(x) == "udp" else 30000, "ms": 300,
                 "error": ""} for x in servers]
            e.settings["stall_check"] = True
            first = e.best()
            e.stall_check()
            check(first is not None and dialect.kind(first) == "tcp" and e.best() is trio[2]
                  and trio[0].result.get("cut") and trio[1].result.get("cut"),
                  f"замёрзшие TCP и HTTP уходят вниз, «Авто» берёт UDP: {first and first.name} → {e.best() and e.best().name}")
        finally:
            tester.probe_data = old_probe
            e.settings["stall_check"] = False
        e.settings["exp_proto"] = False
        check(all(x not in e.pool() and x in e.servers for x in trio),
              "эксперимент выключен — «Авто» их не трогает, серверы в списке")
        e.settings["exp_proto"] = True
        req1 = dialect.request(dialect.check({k: v for k, v in _dial_of(srv).items()}))
        e.vps_proto(vid)
        same = [x for x in e.servers if x.name == name]
        check(len(same) == 1 and dialect.request(_dial_of(same[0])) != req1, "«Новый диалект»: одна ссылка, приветствие другое")
        check(all(len([x for x in e.servers if x.name == name + suf]) == 1 for suf in (" HTTP", " UDP"))
              and sum(1 for x in e.settings["manual_links"] if name in links.parse_link(x).name) == 3, "«Новый диалект» меняет все три варианта, старые ссылки убраны")
        text = "\n".join(e.logs)
        check(upw not in text and "vless://" not in text, "пароль и ссылка не попадают в журнал")
    finally:
        engmod.vps.start = orig_start
        engmod.vps.askpass_helper = _ah
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def _proto_script_run(dial: dict, uid: str, pw: str) -> None:
    """Скрипт своего протокола целиком, но с подставными командами (xray, ss, systemctl, iptables) и путями во
    временной папке: порты выбираются как надо, ключ получает случайный вид и паддинг, настройки — правильный JSON."""
    import subprocess as sp
    from pult import dialect
    tmp = tempfile.mkdtemp(prefix="pult-proto-sh-")
    try:
        bin_ = os.path.join(tmp, "bin")
        os.makedirs(bin_)
        fakes = {
            "id": "echo 0",
            "ss": 'L() { for a in "$@"; do echo "LISTEN 0 4096 $a 0.0.0.0:*"; done; }; '
                  'case "$*" in *t*) L 0.0.0.0:22 0.0.0.0:80 [::]:8080;; *) L 0.0.0.0:3478 0.0.0.0:$BUSYUDP *:53;; esac',
            "systemctl": "exit 0", "iptables": "exit 0", "chown": "exit 0", "sleep": "exit 0", "sysctl": "exit 0",
            "openssl": 'case "$1" in req) while [ $# -gt 0 ]; do case "$1" in -keyout) echo KEY > "$2";; '
                       '-out) echo CERT > "$2";; esac; shift; done;; x509) echo DER;; esac',
            "xray": 'case "$1" in version) echo "Xray 26.11.9 (Xray, Penetrates Everything.)";; '
                    'vlessenc) echo "Authentication: X25519"; '
                    'echo "\\"decryption\\": \\"mlkem768x25519plus.native.600s.PRIVkeyPRIVkeyPRIVkeyPRIVkey_-12345\\""; '
                    'echo "\\"encryption\\": \\"mlkem768x25519plus.native.0rtt.PUBkeyPUBkeyPUBkeyPUBkey_-123456\\""; '
                    'echo "Authentication: ML-KEM-768"; '
                    'echo "\\"decryption\\": \\"mlkem768x25519plus.native.600s.SEED\\""; '
                    'echo "\\"encryption\\": \\"mlkem768x25519plus.native.0rtt.$(printf %0400d 0)\\"";; '
                    'run) exit 0;; esac',
        }
        for name, code in fakes.items():
            with open(os.path.join(bin_, name), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n" + code + "\n")
            os.chmod(os.path.join(bin_, name), 0o755)
        body = vps.proto_script(dial, uid, pw)
        for real in ("/usr/local/etc/xray-proto", "/etc/systemd/system", "/usr/local/sbin", "/etc/sysctl.d"):
            body = body.replace(real, tmp + real)
            os.makedirs(tmp + real, exist_ok=True)
        body = body.replace("X=/usr/local/bin/xray", f"X={bin_}/xray")
        busy = dial["hop"] + 500  # чей-то UDP внутри блока прыжков диалекта — сервер берёт следующий блок
        env = dict(os.environ, PATH=bin_ + os.pathsep + os.environ.get("PATH", ""), BUSYUDP=str(busy))
        r = sp.run(["bash", "-s"], input=body, capture_output=True, text=True, env=env, timeout=60)
        res = next((ln[12:] for ln in r.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        check(bool(res), f"скрипт с подставными командами дошёл до конца: {r.stdout[-300:]} {r.stderr[-300:]}")
        if not res:
            return
        got = vps.parse_proto_result(res)
        nxt = dial["hop"] + 1000 if dial["hop"] + 1000 < dialect.HOP_FIRST + dialect.HOP_BLOCKS * 1000 else dialect.HOP_FIRST
        check(got["tcp"] == 8880 and got["http"] == 2052 and got["udp"] == 3479 and got["hop"] == nxt,
              f"порты: свободные HTTP и UDP, блок прыжков без чужих служб: {got['tcp']}/{got['http']}/{got['udp']}/{got['hop']}")
        pad = dial["encPad"]
        check(got["enc"] == f"mlkem768x25519plus.random.0rtt.{pad}.PUBkeyPUBkeyPUBkeyPUBkey_-123456",
              "ключ клиента — короткий (X25519), вид «полностью случайный», свой паддинг")
        with open(tmp + "/usr/local/etc/xray-proto/config.json", encoding="utf-8") as f:
            cfg = json.load(f)
        dec = f"mlkem768x25519plus.random.600s.{pad}.PRIVkeyPRIVkeyPRIVkeyPRIVkey_-12345"
        check([i["port"] for i in cfg["inbounds"]] == [8880, 2052, 3479, 8443, 3480]
              and all(i["settings"]["decryption"] == dec for i in cfg["inbounds"][:3])
              and got["https"] == 8443 and got["quic"] == 3480
              and got["pin"] == hashlib.sha256(b"DER\n").hexdigest(),
              "настройки сервера: порты подставлены числами, закрытый ключ — у трёх входов VLESS; HTTPS, QUIC и отпечаток")
        nat = open(tmp + "/usr/local/sbin/vedomyj-proto-nat", encoding="utf-8").read()
        unit = open(tmp + "/etc/systemd/system/vedomyj-proto.service", encoding="utf-8").read()
        check(f"--dport {nxt}:{nxt + 999} -j REDIRECT --to-ports 3479" in nat and "@" not in nat.split("\n", 2)[2]
              and "ExecStartPre=+" in unit and "vedomyj-proto-nat add" in unit and "vedomyj-proto-nat del" in unit,
              "прыжки: блок портов перенаправляется на порт UDP, правило ставится и убирается вместе со службой")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _dial_of(srv) -> dict:
    """Диалект обратно из маскировки сервера (для проверки «Новый диалект»)."""
    tcp = srv.outbound["streamSettings"]["finalmask"]["tcp"]
    req = tcp[1]["settings"]["clients"][0][0]["packet"]
    first = req.split("\r\n")[0].split(" ")[1]
    path, query = first.split("?", 1)
    hdr = dict(ln.split(": ", 1) for ln in req.split("\r\n")[1:] if ": " in ln)
    resp = dict(ln.split(": ", 1) for ln in tcp[1]["settings"]["servers"][0][0]["packet"].split("\r\n")[1:] if ": " in ln)
    return {"path": path, "query": query, "host": hdr["Host"], "ua": hdr["User-Agent"], "server": resp["Server"],
            "ctype": resp["Content-Type"], "padMin": tcp[0]["settings"]["paddingMin"], "padMax": tcp[0]["settings"]["paddingMax"]}


@case("DNS-туннель (эксперимент): свой домен, отдельная служба на сервере, шифрование, «Авто» — только когда включён")
def t_vps_xdns():
    import subprocess as sp
    from pult import engine as engmod, protect, settings as settings_mod
    from pult.webui import UIServer
    for good, want in (("T.Example.RU.", "t.example.ru"), ("t.my-site.ru", "t.my-site.ru"), ("т.пример.рф", "xn--r1a.xn--e1afmkfd.xn--p1ai")):
        check(vps.check_domain(good) == want, f"домен {good} → {want}")
    for bad in ("example.ru", "t.example.ru;reboot", "t.$(id).ru", "t..ru", "-t.example.ru", "t.example.ru\nx", "a" * 70 + ".ru.ru", ""):
        try:
            vps.check_domain(bad)
            check(False, f"плохой домен принят: {bad!r}")
        except vps.VpsError:
            pass
    uid, pw = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab", vps.xdns_password()
    check(re.fullmatch(r"[A-Za-z0-9_-]{20,40}", pw) is not None and pw != vps.xdns_password(), "пароль шифрования случайный")
    body = vps.xdns_script("t.example.ru", uid, pw)
    cfg = json.loads(body.split("<<'JSON'\n", 1)[1].split("\nJSON\n", 1)[0])
    ib = cfg["inbounds"][0]
    udp = ib["streamSettings"]["finalmask"]["udp"]
    check(ib["port"] == vps.XDNS_PORT and ib["streamSettings"]["network"] == "kcp"
          and [x["type"] for x in udp] == ["mkcp-legacy", "xdns"] and udp[0]["settings"]["value"] == pw
          and udp[1]["settings"]["domains"][0]["names"] == ["t.example.ru"] and "resolvers" not in udp[1]["settings"],
          "сервер: mKCP, внутри шифрование AES с паролем, снаружи DNS-запросы к своему домену")
    check({"type": "field", "ip": ["geoip:private"], "outboundTag": "block"} in cfg["routing"]["rules"],
          "через туннель не попасть во внутреннюю сеть сервера")
    check("vedomyj-xdns" in body and "/usr/local/etc/xray/config.json" not in body and "--dport 53" in body
          and "REDIRECT --to-ports 5300" in body and "xdns_dns53" in body and "chmod 640" in body,
          "отдельная служба (основной Xray не трогается), порт 53 → 5300, чужой DNS-сервер не ломаем, пароль закрыт")
    check("NEED=26.10.21" in body and "install-release.sh" in body, "старое ядро на сервере обновляется (XDNS — с 26.10.21)")
    check(cfg["inbounds"][0]["settings"]["decryption"] == "__DEC__" and "vlessenc" in body and 'sed -i "s|__DEC__|$DEC|"' in body,
          "шифрование VLESS: ключ создаёт сам сервер, закрытая часть остаётся на нём")
    codes = set(re.findall(r"fail (\w+)", vps.XDNS_SCRIPT))
    check(codes and all(c in vps.ERRORS for c in codes), f"у каждой ошибки скрипта есть понятный текст: {codes - set(vps.ERRORS)}")
    for args in (("t.example.ru", "x;reboot", pw), ("t.example.ru", uid, "$(reboot)aaaaaaaaaaaa"), ("t.example.ru", uid, "short")):
        try:
            vps.xdns_script(*args)
            check(False, f"опасные параметры приняты: {args}")
        except vps.VpsError:
            pass
    try:
        vps.xdns_script("t.example.ru", uid, pw, iface="eth0;reboot")
        check(False, "опасное имя интерфейса принято")
    except vps.VpsError:
        pass
    if sys.platform != "win32" and shutil.which("bash"):
        r = sp.run(["bash", "-n"], input=body, capture_output=True, text=True)
        check(r.returncode == 0, f"скрипт без ошибок синтаксиса bash: {r.stderr[:200]}")
    enc = "mlkem768x25519plus.native.0rtt.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf"
    check(vps.parse_xdns_result(f"5300|26.10.31|{enc}") == (5300, "26.10.31", enc), "ответ сервера")
    for bad in ("5300", "5300|26.10.31", "x|26.10.31|" + enc, "5300|26.10.31|x", "5300|$(id)|" + enc, f"5300|26.10.31|{enc};id"):
        try:
            vps.parse_xdns_result(bad)
            check(False, f"непонятный ответ принят: {bad}")
        except vps.VpsError:
            pass
    link = vps.make_xdns_link("t.example.ru", uid, pw, enc, "VPS · DNS-туннель")
    srv = links.parse_link(link)
    ss = srv.outbound["streamSettings"]
    v = srv.outbound["settings"]["vnext"][0]
    xd = ss["finalmask"]["udp"][1]["settings"]
    check(v["address"] == "77.88.8.8" and v["port"] == 53 and ss["network"] == "kcp"
          and xd["resolvers"] == [{"addrs": ["udp://77.88.8.8:53", "udp://77.88.8.1:53"]}]
          and ss["finalmask"]["udp"][0]["settings"]["value"] == pw and links.is_xdns(srv),
          "ссылка: запросы идут через DNS Яндекса, а не на адрес сервера (при белых списках он закрыт)")
    check(v["users"][0]["encryption"] == enc and not srv.insecure and srv.supported,
          "с шифрованием VLESS: новое ядро запускает (без него ядра с 26.7.11 не пускают VLESS без TLS к публичным адресам)")
    try:
        vps.make_xdns_link("t.example.ru", uid, pw, "none", "X")
        check(False, "ссылка без шифрования VLESS принята")
    except vps.VpsError:
        pass
    check(ss["kcpSettings"]["mtu"] == links.xdns_mtu("t.example.ru") and ss["kcpSettings"]["tti"] == 200
          and links.xdns_mtu("t.a.ru") > links.xdns_mtu("t." + "x" * 40 + ".ru"), "пакеты mKCP — по длине домена")
    check(xray.needs_new_core(srv, "26.10.10") and not xray.needs_new_core(srv, "26.10.21"), "старое ядро — подсказка обновить")
    check(xray.proxy_outbounds(srv, "proxy", False, "26.9.30") == [{"tag": "proxy", "protocol": "blackhole"}]
          and xray.proxy_outbounds(srv, "proxy", False, "26.10.31")[0]["streamSettings"]["network"] == "kcp",
          "у старого ядра — заглушка: из-за одного сервера не ломается весь конфиг")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig_start = vps.start
    scenario = {"lines": [], "bodies": []}

    def fake_start(host, port, user, script_path, out_path, hint="", body=None):
        scenario["bodies"].append(body)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(scenario["lines"]) + "\n")
        return sp.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])

    try:
        engmod.vps.start = fake_start
        _ah = engmod.vps.askpass_helper  # 1.39.3: эти проверки — про окно ssh
        engmod.vps.askpass_helper = lambda d: ""
        e = make_engine(tmp)
        e.startup()
        scenario["lines"] = ["PULT_RESULT:3f1c2a9e-1b2c-4d5e-8f90-1234567890ab|cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4"
                             "|0123456789abcdef|a1b2c3d4e5f6"]
        e.vps_setup("203.0.113.10", 22, "root", "Germany")
        vid = e.vps_view()[0]["id"]
        try:
            e.vps_xdns(vid, "t.example.ru")
            check(False, "эксперимент выключен — установка не должна идти")
        except RuntimeError:
            pass
        check(protect.PRO_KEYS.count("exp_xdns") == 1 and settings_mod.DEFAULTS["exp_xdns"] is False,
              "эксперимент выключен по умолчанию и есть в профессиональных настройках")
        e.settings["exp_xdns"] = True
        scenario["lines"] = ["PULT_STEP:xdns", f"PULT_RESULT:5300|26.10.31|{enc}"]
        name = e.vps_xdns(vid, "T.Example.RU")
        srv = next(x for x in e.servers if x.name == name)
        sent = scenario["bodies"][-1]
        upw = srv.outbound["streamSettings"]["finalmask"]["udp"][0]["settings"]["value"]
        check(links.is_xdns(srv) and upw in sent and "t.example.ru" in sent and e.vps_view()[0]["xdns"] == "t.example.ru",
              "сервер добавлен в свои серверы, пароль у сервера и программы один")
        check(e.server_info(srv)["protocol"] == "DNS", "в списке подписан как DNS")
        check(srv in e.pool(), "эксперимент включён — «Авто» пробует DNS-туннель")
        e.settings["exp_xdns"] = False
        check(srv not in e.pool() and srv in e.servers, "эксперимент выключен — «Авто» его не трогает, сервер остаётся в списке")
        e.settings["exp_xdns"] = True
        name2 = e.vps_xdns(vid, "t.example.ru")
        check(name2 == name and sum(1 for x in e.servers if x.name == name) == 1, "переустановка заменяет прежнюю ссылку")
        text = "\n".join(e.logs)
        check(upw not in text and "vless://" not in text, "пароль и ссылка не попадают в журнал")
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        scenario["lines"] = ["PULT_ERROR:xdns_dns53"]
        try:
            e.vps_xdns(vid, "t.example.ru")
            check(False, "ошибка на сервере должна дойти до человека")
        except RuntimeError as exc:
            check("порту 53" in str(exc), f"понятная причина: {exc}")
    finally:
        engmod.vps.start = orig_start
        engmod.vps.askpass_helper = _ah
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("1.35.1 Свой сервер: обновить Xray без смены ключей, перезапуск, перезагрузка, вход без пароля (ключ)")
@case("Полная проверка в окне программы (1.39.3): без командной строки, ход строками, итог списком, «Стоп»")
def t_fullcheck_inapp():
    with tempfile.TemporaryDirectory() as tmp:
        e = make_engine(tmp)
        try:
            e.admin_prepare = lambda: "skip"
            with open(os.path.join(tmp, "full_check.py"), "w", encoding="utf-8") as f:
                f.write("import json,sys,time\n"
                        "print('Enigma full check.'); print('Code check...', flush=True)\n"
                        "if '--slow' in open(__file__, encoding='utf-8').read() and len(sys.argv) > 99: pass\n"
                        "assert '--no-open' in sys.argv\n"
                        "out = sys.argv[sys.argv.index('--json-out') + 1]\n"
                        "rep = {'items': [{'level': 'ok', 'title': 'Python', 'detail': '', 'section': 'install'},"
                        "{'level': 'error', 'title': 'Сервер X', 'detail': 'нет ответа', 'section': 'battle'}],"
                        "'errors': 1, 'warnings': 0, 'summary': ['VPN в бою: ошибок 1'], 'path': __file__}\n"
                        "json.dump(rep, open(out, 'w', encoding='utf-8'), ensure_ascii=False)\n"
                        "print('Result: 1 errors')\n")
            e.full_check_run()
            fc = e.state()["fullcheck"]
            check(fc and not fc["running"] and fc["errors"] == 1 and len(fc["items"]) == 2 and fc["has_report"]
                  and any("Code check" in x for x in fc["lines"]), f"ход и итог в окне: {fc}")
            check("Enigma full check" in e.full_check_report(), "отчёт копируется")
            check(any(ev == "fullcheck" for ev, _ in e.events), "окно узнаёт о ходе проверки")
            check(e._kind_of("Полная проверка") == "fullcheck", "кнопка «Стоп» у полной проверки")
            # «Стоп»: процесс проверки останавливается, задача — «остановлено»
            with open(os.path.join(tmp, "full_check.py"), "w", encoding="utf-8") as f:
                f.write("import time\nprint('running', flush=True)\ntime.sleep(60)\n")
            stop = __import__("threading").Event()
            e.task_stop = lambda: stop
            __import__("threading").Timer(1.5, stop.set).start()
            t0 = time.time()
            try:
                e.full_check_run()
                check(False, "«Стоп» не остановил проверку")
            except engmod.Cancelled:
                pass
            check(time.time() - t0 < 20 and e.state()["fullcheck"]["stopped"], "остановилась быстро")
        finally:
            e.shutdown() if hasattr(e, "shutdown") else None


@case("Свой сервер (1.39.3): пароль в окне программы, без окна ssh; командная строка сервера")
def t_vps_password_ui():
    """1.39.3: пароль от сервера — в окне программы (ssh без окна, пароль отдаёт помощник), командная строка."""
    import subprocess as sp
    import threading as th
    from pult import secure
    # помощник: пароль — только с верным токеном и только тому, кто спросил
    with tempfile.TemporaryDirectory() as tmp:
        helper = vps.askpass_helper(tmp)
        check(bool(helper) and os.path.isfile(helper), "обёртка помощника создана")
        with open(helper, encoding="utf-8") as f:
            body = f.read()
        check("askpass.py" in body and "-I" in body, f"обёртка зовёт askpass.py: {body!r}")
        asked = []
        ap = vps.Askpass(lambda: asked.append(1) or "Pa ss-wörd1")
        try:
            env = ap.env(helper)
            check(env["SSH_ASKPASS_REQUIRE"] == "force" and env["SSH_ASKPASS"] == helper and env["DISPLAY"], "переменные для ssh")
            py = [sys.executable, "-I", os.path.join(APP_DIR, "pult", "askpass.py")]
            out = sp.run(py + ["root@x's password: "], env=env, capture_output=True, text=True, encoding="utf-8", timeout=30)
            check(out.returncode == 0 and out.stdout == "Pa ss-wörd1\n" and ap.asked == 1, f"помощник отдал пароль: {out}")
            bad = dict(env, ENIGMA_ASKPASS_TOKEN="0" * 48)
            out = sp.run(py, env=bad, capture_output=True, text=True, timeout=30)
            check(out.returncode != 0 and not out.stdout and ap.asked == 1 and len(asked) == 1, "чужой токен — без пароля")
        finally:
            ap.close()
    # настоящий ssh этой системы берёт пароль у помощника (без сервера: ключ с паролем открывает ssh-keygen тем же
    # путём, что и пароль сервера — read_passphrase → SSH_ASKPASS); в Windows — без окна
    kg = vps.keygen_path()
    if kg:
        with tempfile.TemporaryDirectory() as tmp:
            key = os.path.join(tmp, "k")
            r = sp.run([kg, "-q", "-t", "ed25519", "-N", "Pa ss-wörd1", "-C", "t", "-f", key], capture_output=True, timeout=60,
                       stdin=sp.DEVNULL)
            if r.returncode == 0:
                helper = vps.askpass_helper(tmp)
                ap = vps.Askpass(lambda: "Pa ss-wörd1")
                try:
                    kw = {"creationflags": sp.CREATE_NO_WINDOW} if sys.platform == "win32" else {"start_new_session": True}
                    r = sp.run([kg, "-y", "-f", key], env=ap.env(helper), capture_output=True, text=True, timeout=60,
                               stdin=sp.DEVNULL, **kw)
                    check(r.returncode == 0 and r.stdout.startswith("ssh-ed25519 ") and ap.asked >= 1,
                          f"ssh этой системы взял пароль у помощника: {r.returncode} {r.stdout[:60]!r} {r.stderr[:300]!r} asked={ap.asked}")
                finally:
                    ap.close()
    check(vps.password_failure.__doc__ is not None, "есть разбор причин")
    # командная строка: команда — base64 (никаких подстановок), вывод — PULT_OUT
    body = vps.shell_script("echo 'a b' \"$HOME\"; echo привет; exit 3")
    check("PULT_OUT" in body and "base64 -d" in body and "привет" not in body and "timeout 110" in body, "команда передаётся в base64")
    for bad in ("", "   ", "x" * 9000):
        try:
            vps.shell_script(bad)
            check(False, f"плохая команда принята: {bad[:10]!r}")
        except vps.VpsError:
            pass
    bash = shutil.which("bash") if sys.platform != "win32" else ""
    if bash and shutil.which("base64") and shutil.which("timeout"):
        with tempfile.TemporaryDirectory() as tmp:
            outp = os.path.join(tmp, "o.log")
            with open(outp, "w") as f:
                sp.run([bash, "-c", body], stdout=f, stderr=sp.STDOUT, timeout=60)
            got = vps.read_shell_out(outp)
            _, _, res = vps.read_progress(outp)
            check(got.startswith("a b ") and "привет" in got and res == "rc=3", f"вывод и код: {got!r} {res!r}")
    # движок: ключа нет → окно программы спрашивает пароль; неверный → ещё раз с ошибкой; отмена → «остановлено»
    old_backend = secure.BACKEND
    secure.BACKEND = (lambda b: b, lambda b: b)
    old_start, old_helper = vps.start_password, vps.askpass_helper
    calls = []

    def fake_start(host, port, user, script_path, out_path, err_path, body, ap, helper, remote="bash -s"):
        # как ssh: просит пароль у помощника (тем же путём, что и ssh — через окружение)
        env = ap.env(helper)
        code = ("import os,subprocess,sys\n"
                f"pw=subprocess.run([sys.executable,'-I',{os.path.join(APP_DIR, 'pult', 'askpass.py')!r}],capture_output=True,text=True,encoding='utf-8').stdout.strip()\n"
                f"ok=pw=='right pass'\n"
                f"open({out_path!r},'w').write('PULT_RESULT:done\\n' if ok else '')\n"
                f"open({err_path!r},'w').write('' if ok else 'root@h: Permission denied (password).')\n"
                "sys.exit(0 if ok else 255)\n")
        calls.append(1)
        return sp.Popen([sys.executable, "-I", "-c", code], env=env)

    vps.start_password = fake_start
    vps.askpass_helper = lambda d: "fake-helper"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            e = make_engine(tmp)
            try:
                e.settings["vps_key_login"] = False
                h = {"id": "p1", "host": "198.51.100.9", "port": 22, "user": "root", "name": "My", "status": "ok"}
                e.settings["vps_hosts"] = [h]
                seen = []
                answers = ["wrong", "right pass"]

                def ui():
                    end = time.time() + 30
                    while time.time() < end and answers:
                        ask = e.state().get("vps_ask")
                        if ask and (not seen or seen[-1]["id"] != ask["id"]):
                            seen.append(ask)
                            check("pass" not in json.dumps(ask), "в состоянии нет пароля")
                            e.vps_password(ask["id"], answers.pop(0))
                        time.sleep(0.05)
                t = th.Thread(target=ui, daemon=True)
                t.start()
                res = e._vps_run(h, "#!/bin/bash\necho\n", "Не вышло", timeout=30)
                t.join(5)
                check(res == "done" and len(calls) == 2 and len(seen) == 2, f"неверный, потом верный пароль: {res} {calls} {seen}")
                check(not seen[0]["error"] and "не подошёл" in seen[1]["error"], f"вторая просьба — с причиной: {seen}")
                check(e.state().get("vps_ask") is None, "после входа окно пароля закрыто")
                logs = json.dumps(e.logs_view(), ensure_ascii=False)
                check("right pass" not in logs and "wrong" not in logs, "пароля нет в журнале")
                # отмена в окне
                calls.clear()

                def cancel():
                    end = time.time() + 30
                    while time.time() < end:
                        ask = e.state().get("vps_ask")
                        if ask:
                            e.vps_password(ask["id"], cancel=True)
                            return
                        time.sleep(0.05)
                t = th.Thread(target=cancel, daemon=True)
                t.start()
                try:
                    e._vps_run(h, "#!/bin/bash\necho\n", "Не вышло", timeout=30)
                    check(False, "отмена не сработала")
                except Exception as exc:  # noqa: BLE001
                    check(exc.__class__.__name__ == "Cancelled" and len(calls) == 1, f"отмена окна — остановка: {exc!r} {calls}")
                t.join(5)
                check(not e.vps_password("nope", "x"), "ответ без просьбы не принимается")
            finally:
                e.shutdown() if hasattr(e, "shutdown") else None
    finally:
        vps.start_password, vps.askpass_helper = old_start, old_helper
        secure.BACKEND = old_backend


def t_vps_panel():
    import subprocess as sp
    from pult import secure
    bash = _real_bash()
    pub = "ssh-ed25519 " + "A" * 68 + " enigma"
    for action in ("update", "restart", "reboot"):
        body = vps.panel_script(action)
        check("\r" not in body and "PULT_" in body, f"скрипт «{action}»")
    up = vps.panel_script("update")
    check("@ install" in up and "run -test" in up and "xray.enigma-old" in up and "vedomyj-proto" in up
          and "x25519" not in up and "uuid" not in up, "обновление: официальный установщик, проверка настроек, откат; ключи не трогаются")
    check("nohup setsid" in vps.panel_script("reboot"), "перезагрузка — в фоне, ssh успевает закрыться")
    try:
        vps.panel_script("rm")
        check(False, "неизвестное действие")
    except vps.VpsError:
        pass
    for bad in ("ssh-ed25519 AAA; rm -rf / enigma", "ssh-rsa " + "A" * 68 + " enigma", pub + "\nx", "ssh-ed25519 " + "A" * 68 + " x'"):
        try:
            vps.with_key("#!/bin/bash\necho", bad)
            check(False, f"неверный ключ принят: {bad!r}")
        except vps.VpsError:
            pass
    wk = vps.with_key(vps.status_script(), pub)
    check(wk.startswith("#!/bin/bash\n# Enigma: passwordless") and wk.count(pub) == 3 and "/proc/loadavg" in wk,
          "ключ дописывается в начале скрипта, после #!")
    check(vps.parse_update("26.11.9|26.12.1") == ("26.11.9", "26.12.1", "") and vps.parse_update("?|26.12.1")[0] == "?",
          "версии после обновления")
    for bad in ("1|2|3", "26.1;rm|1.2", ""):
        try:
            vps.parse_update(bad)
            check(False, f"мусор принят: {bad!r}")
        except vps.VpsError:
            pass
    st = vps.parse_status("1|2|3|4|5|6|active|7|8|26.11.9")
    check(st["version"] == "26.11.9" and vps.parse_status("1|2|3|4|5|6|active|7|8")["version"] == "", "версия Xray в состоянии")
    if bash:
        for body in [vps.panel_script(a) for a in ("update", "restart", "reboot")] + [wk, vps.key_remove_script(pub)]:
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, newline="\n") as f:
                f.write(body)
            check(sp.run([bash, "-n", f.name]).returncode == 0, "в скрипте панели ошибка синтаксиса")
            os.remove(f.name)
    if shutil.which("bash") and sys.platform != "win32":
        home = tempfile.mkdtemp(prefix="pult-selftest-home-")
        try:
            env = dict(os.environ, HOME=home)
            for _ in range(2):
                out = sp.run(["bash", "-c", vps.KEY_SNIPPET.replace("__KEY__", pub)], env=env, capture_output=True,
                             text=True, timeout=20).stdout
                check("PULT_KEY:ok" in out, f"ключ дописан: {out}")
            ak = os.path.join(home, ".ssh", "authorized_keys")
            with open(ak, "a") as f:
                f.write("ssh-ed25519 OTHER other\n")
            with open(ak) as f:
                check(f.read().count(pub) == 1, "ключ не дублируется")
            check(oct(os.stat(ak).st_mode & 0o777) == "0o600" and oct(os.stat(os.path.dirname(ak)).st_mode & 0o777) == "0o700",
                  "права на ~/.ssh как требует sshd")
            out = sp.run(["bash", "-c", vps.key_remove_script(pub)], env=env, capture_output=True, text=True, timeout=20).stdout
            with open(ak) as f:
                rest = f.read()
            check("PULT_RESULT:ok" in out and pub not in rest and "OTHER" in rest, "ключ убирается, чужие остаются")
        finally:
            shutil.rmtree(home, ignore_errors=True)
    # движок: первый раз — окно с паролем (ключ дописывается), дальше — по ключу без окна
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig = (vps.start, vps.start_batch, vps.make_key)
    calls = {"window": [], "batch": [], "batch_lines": [], "batch_code": 0, "batch_err": "", "lines": []}

    def fake_start(host, port, user, script_path, out_path, hint="", body=None):
        calls["window"].append(body)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join((["PULT_KEY:ok"] if "__KEY__" not in body and pub in body else []) + calls["lines"]) + "\n")
        return sp.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])

    def fake_batch(host, port, user, key_path, script_path, out_path, err_path, body):
        with open(key_path, "rb") as f:
            calls["batch"].append((f.read(), body, oct(os.stat(key_path).st_mode & 0o777)))
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(calls["batch_lines"]) + "\n")
        with open(err_path, "w", encoding="utf-8") as f:
            f.write(calls["batch_err"])
        return sp.Popen([sys.executable, "-c", f"import sys, time; time.sleep(0.3); sys.exit({calls['batch_code']})"])
    try:
        engmod.vps.start, engmod.vps.start_batch = fake_start, fake_batch
        engmod.vps.make_key = lambda d: (b"-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n", pub)
        e = make_engine(tmp)
        e.startup()
        calls["lines"] = ["PULT_RESULT:90061|0.15 0.10 0.05|310/1987|3.1G/25G|123456|654321|active|4|1|26.11.9"]
        e.vps_add("203.0.113.10", 22, "root", "VPS")
        h = e.vps_view()[0]
        check(len(calls["window"]) == 1 and pub in calls["window"][0] and h["key"], "первый вход — окно, ключ дописан на сервер")
        check(h["status"]["version"] == "26.11.9", "версия Xray на сервере видна")
        kb = open(os.path.join(tmp, "data", "vps", "key.bin"), "rb").read()
        check(b"SECRET" not in kb or not secure.available(), "закрытый ключ на диске зашифрован")
        calls["batch_lines"] = ["PULT_STEP:update", "PULT_STEP:check", "PULT_RESULT:26.11.9|26.12.1"]
        r = e.vps_update(h["id"])
        check(r == {"old": "26.11.9", "new": "26.12.1"} and len(calls["window"]) == 1 and len(calls["batch"]) == 1,
              f"обновление Xray — по ключу, без окна: {r}")
        check(b"SECRET" in calls["batch"][0][0] and "xray.enigma-old" in calls["batch"][0][1], "ключ передан ssh, скрипт — обновление")
        if sys.platform != "win32":
            check(calls["batch"][0][2] == "0o600", "временный ключ — только для себя")
        check(not [x for x in os.listdir(os.path.join(tmp, "data", "vps")) if x.startswith("k-")], "временный ключ удалён")
        check(e.vps_view()[0]["status"]["version"] == "26.12.1", "версия в карточке обновилась")
        calls["batch_lines"] = ["PULT_RESULT:ok"]
        e.vps_restart(h["id"])
        e.vps_reboot(h["id"])
        check(len(calls["batch"]) == 3 and "systemctl reboot" in calls["batch"][-1][1], "перезапуск и перезагрузка — по ключу")
        # ключ на сервере больше не принят — окно пароля, ключ снова дописывается
        calls["batch_lines"], calls["batch_code"], calls["batch_err"] = [], 255, "root@203.0.113.10: Permission denied (publickey)."
        calls["lines"] = ["PULT_RESULT:ok"]
        e.vps_restart(h["id"])
        check(len(calls["window"]) == 2 and e.vps_view()[0]["key"], "ключ не принят — окно для пароля, ключ дописан снова")
        # сервер не отвечает — окно пароля не открывается зря
        calls["batch_err"] = "ssh: connect to host 203.0.113.10 port 22: Connection timed out"
        try:
            e.vps_restart(h["id"])
            check(False, "недоступный сервер — ошибка")
        except RuntimeError as exc:
            check("не отвечает" in str(exc) and len(calls["window"]) == 2, f"сервер не отвечает: {exc}")
        # только по паролю: ключ убирается с сервера и больше не дописывается
        calls["batch_code"], calls["batch_err"], calls["batch_lines"] = 0, "", ["PULT_RESULT:ok"]
        e.vps_key_forget(h["id"])
        check("grep -vxF" in calls["batch"][-1][1] and not e.vps_view()[0]["key"], "ключ убран с сервера")
        calls["lines"] = ["PULT_RESULT:ok"]
        e.vps_restart(h["id"])
        check(len(calls["window"]) == 3 and pub not in calls["window"][-1], "дальше — только по паролю, ключ не дописывается")
        # выключено в настройках — ключ не создаётся и не используется
        e.settings["vps_key_login"] = False
        check(e._vps_pub() == "", "вход по ключу можно выключить")
    finally:
        engmod.vps.start, engmod.vps.start_batch, engmod.vps.make_key = orig
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Мастер своего сервера: скрипт, ход установки, ссылки и проверка")
def t_vps():
    import subprocess as sp
    sh = vps.script()
    check("XTLS/Xray-install" in sh and "xtls-rprx-vision" in sh and "PULT_RESULT" in sh and "\r" not in sh,
          "скрипт установки")
    bash = _real_bash()
    if bash:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, newline="\n") as f:
            f.write(sh)
        check(sp.run([bash, "-n", f.name]).returncode == 0, "в скрипте установки ошибка синтаксиса")
        os.remove(f.name)
    for bad in (("1.2.3.4; rm -rf /", 22, "root"), ("1.2.3.4", 22, "root; ls"), ("1.2.3.4", "x", "root"), ("", 22, "root")):
        try:
            vps.check_input(*bad)
            check(False, f"мастер должен отклонить {bad}")
        except vps.VpsError:
            pass
    check(vps.check_input(" 203.0.113.10 ", "2222", "") == ("203.0.113.10", 2222, "root"), "ввод данных сервера")
    try:
        vps.make_links("1.2.3.4", "x|y|z|w", "a")
        check(False, "мусорный ответ сервера должен отклоняться")
    except vps.VpsError:
        pass
    # 1.38.3: у файлов /proc размер всегда 0 — «[ -s /proc/…]» всегда ложно (так IPv6 никогда бы не включался)
    for name in dir(vps):
        val = getattr(vps, name)
        if isinstance(val, str) and val.startswith("#!/bin/bash"):
            check(not re.search(r"-s\s+/proc/", val), f"{name}: проверка файла /proc по размеру (всегда пусто)")
    # 1.38.3: запасной вход по IPv6 — только публичный адрес, те же ключи, в квадратных скобках
    res4 = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab|" + "A" * 43 + "|ab12|cd34ef"
    check(len(vps.make_links("203.0.113.7", res4, "Home")) == 2, "без IPv6 — две ссылки, как раньше")
    l6 = vps.make_links("203.0.113.7", res4 + "|2001:4860:4860::8888", "Home")
    check(len(l6) == 4 and "@[2001:4860:4860::8888]:443?" in l6[2] and l6[2].endswith("%20%C2%B7%20IPv6"),
          f"ссылки IPv6: {l6[2:]}")
    v6 = links.parse_link(l6[3])
    check(v6 and v6.address == "2001:4860:4860::8888" and "IPv6" in v6.name, "ссылка IPv6 разбирается")
    for junk in ("fd00::1", "::1", "fe80::1", "1.2.3.4", "2001:4860::8888; rm -rf /", "zzz"):
        check(len(vps.make_links("203.0.113.7", res4 + "|" + junk, "x")) == 2, f"не публичный IPv6 не берётся: {junk}")
    check(vps.parse_update("26.1.1|26.2.0") == ("26.1.1", "26.2.0", "")
          and vps.parse_update("26.1.1|26.2.0|2001:4860:4860::8888")[2] == "2001:4860:4860::8888", "ответ обновления")
    with tempfile.TemporaryDirectory() as tmp6:
        e6 = make_engine(tmp6)
        try:
            e6.add_servers("\n".join(l6[:2]))
            h6 = {"id": "v6test", "host": "203.0.113.7", "name": "Home", "friends": [{"id": "f", "name": "Friend",
                                                                                     "links": l6[:2]}]}
            e6.settings["vps_hosts"] = [h6]
            check(e6._vps_add_v6(h6, "2001:4860:4860::8888") == 2 and len(h6["friends"][0]["links"]) == 4
                  and h6["ip6"] == "2001:4860:4860::8888", "IPv6 добавлен себе и в ключ друга")
            check(e6._vps_add_v6(h6, "2001:4860:4860::8888") == 0 and len(h6["friends"][0]["links"]) == 4,
                  "повторное «Обновить» не плодит дубли")
        finally:
            e6.shutdown()
    # скрипты для своего сервера: состояние и ключи для друзей
    for body in (vps.status_script(), vps.friend_script("add"),
                 vps.friend_script("remove", "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab")):
        check("\r" not in body and "__" not in body.replace("__name__", ""), "в скрипте остались заготовки")
        if bash:
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, newline="\n") as f:
                f.write(body)
            check(sp.run([bash, "-n", f.name]).returncode == 0, "в скрипте для сервера ошибка синтаксиса")
            os.remove(f.name)
    for bad in (("remove", "x; rm -rf /"), ("drop", "")):
        try:
            vps.friend_script(*bad)
            check(False, f"скрипт для друга должен отклонить {bad}")
        except vps.VpsError:
            pass
    if shutil.which("bash") and sys.platform != "win32":
        # скрипт состояния только читает — его можно запустить прямо здесь
        out = sp.run(["bash", "-c", vps.status_script()], capture_output=True, text=True, timeout=30).stdout
        line = next((ln[12:] for ln in out.splitlines() if ln.startswith("PULT_RESULT:")), "")
        st_ = vps.parse_status(line)
        check(st_["uptime_s"] > 0 and isinstance(st_["rx"], int), f"состояние сервера: {st_}")
    # правка настроек Xray на сервере (кусок на python): добавить и убрать пользователя в обоих входах
    py = vps.FRIEND_SCRIPT.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    cfg_text = vps.script().split("<<JSON\n", 1)[1].split("\nJSON\n", 1)[0]
    for k, v in (("$UUID", "11111111-2222-3333-4444-555555555555"), ("$PRIV", "privKEY"), ("$SID", "abcd"),
                 ("$XPATH", "f00d")):
        cfg_text = cfg_text.replace(k, v)
    work = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        cfg_path = os.path.join(work, "config.json")
        with open(cfg_path, "w") as f:
            f.write(cfg_text)
        fid = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab"
        r = sp.run([sys.executable, "-I", "-c", py, cfg_path, "add", fid], capture_output=True, text=True)
        check(r.returncode == 0 and r.stdout.strip() == "privKEY|abcd|f00d", f"скрипт для друга: {r.stdout} {r.stderr}")
        new = json.load(open(cfg_path[:-5] + ".new.json"))
        ids = [[c["id"] for c in ib["settings"]["clients"]] for ib in new["inbounds"]]
        check(all(fid in i and "11111111-2222-3333-4444-555555555555" in i for i in ids),
              "ключ друга нужен в обоих входах, свой ключ остаётся")
        check(any(c.get("flow") == "xtls-rprx-vision" for c in new["inbounds"][0]["settings"]["clients"]
                  if c["id"] == fid), "у ключа друга в Reality нужен flow")
        os.replace(cfg_path[:-5] + ".new.json", cfg_path)
        r = sp.run([sys.executable, "-I", "-c", py, cfg_path, "remove", fid], capture_output=True, text=True)
        new = json.load(open(cfg_path[:-5] + ".new.json"))
        check(r.returncode == 0 and all(fid not in [c["id"] for c in ib["settings"]["clients"]] for ib in new["inbounds"]),
              "ключ друга должен удаляться")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    orig_start = vps.start
    scenario = {"lines": [], "bodies": []}

    def fake_start(host, port, user, script_path, out_path, hint="", body=None):
        check("пароль" in hint or "password" in hint, "в окне ssh нужна подсказка про пароль")
        scenario["bodies"].append(body)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("\n".join(scenario["lines"]) + "\n")
        return sp.Popen([sys.executable, "-c", "import time; time.sleep(0.5)"])

    try:
        engmod.vps.start = fake_start
        _ah = engmod.vps.askpass_helper  # 1.39.3: эти проверки — про окно ssh
        engmod.vps.askpass_helper = lambda d: ""
        e = make_engine(tmp)
        e.startup()
        scenario["lines"] = ["PULT_STEP:packages", "PULT_STEP:xray", "PULT_STEP:start",
                             "PULT_RESULT:3f1c2a9e-1b2c-4d5e-8f90-1234567890ab|"
                             "cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4|0123456789abcdef|a1b2c3d4e5f6"]
        links_ = e.vps_setup("203.0.113.10", 22, "root", "My server")
        mine = [s for s in e.servers if s.link in links_]
        check(len(mine) == 2 and mine[0].name == "My server" and all((s.result or {}).get("tested_at") for s in mine),
              "мастер должен добавить и сразу проверить свой сервер")
        check(not os.path.exists(os.path.join(e.paths.data_dir, "vps_install.sh")), "скрипт после установки удаляется")
        check(not os.path.exists(os.path.join(e.paths.data_dir, "vps_install.log")),
              "ответ сервера с ключом после установки удаляется")
        hosts = e.vps_view()
        check(len(hosts) == 1 and hosts[0]["host"] == "203.0.113.10" and hosts[0]["name"] == "My server",
              f"настроенный сервер запоминается: {hosts}")
        from pult import settings as settings_mod
        check("vps_hosts" in settings_mod.SECRET_KEYS and not any("pass" in k for k in e.settings["vps_hosts"][0]),
              "свой сервер хранится зашифрованным и без пароля")
        vid = hosts[0]["id"]
        scenario["lines"] = ["PULT_RESULT:90061|0.15 0.10 0.05|310/1987|3.1G/25G|123456|654321|active|4|1"]
        st_ = e.vps_status(vid)
        check(st_["conns"] == 4 and st_["xray"] == "active" and e.vps_view()[0]["status"]["mem_mb"] == "310/1987",
              f"состояние своего сервера: {st_}")
        check(scenario["bodies"][-1] and "/proc/loadavg" in scenario["bodies"][-1], "на сервер уходит скрипт состояния")
        fid = "7e57f00d-1b2c-4d5e-8f90-1234567890ab"
        scenario["lines"] = [f"PULT_RESULT:{fid}|cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4|0123456789abcdef|a1b2c3d4e5f6"]
        e.vps_friend_add(vid, "Alex")
        friends = e.vps_view()[0]["friends"]
        check(len(friends) == 1 and friends[0]["name"] == "Alex" and "links" not in friends[0],
              f"ключ для друга (в окно программы — без ссылки): {friends}")
        items = [i for i in e.share_items() if i["kind"] == "friend"]
        check(items and e.share_text(items[0]["id"]).startswith(f"vless://{fid}@203.0.113.10:443"),
              "QR-код для друга — его собственный ключ")
        scenario["lines"] = [f"PULT_RESULT:{fid}|cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4|0123456789abcdef|a1b2c3d4e5f6"]
        e.vps_friend_remove(vid, fid)
        check(fid in scenario["bodies"][-1] and 'ACTION="remove"' in scenario["bodies"][-1] and not e.vps_view()[0]["friends"],
              "ключ друга удаляется на сервере и в программе")
        check(not os.path.exists(os.path.join(e.paths.data_dir, "vps_task.log")), "ответ сервера не остаётся на диске")
        scenario["lines"] = ["PULT_ERROR:noxray"]
        try:
            e.vps_friend_add(vid, "Petya")
            check(False, "ошибка на сервере должна дойти до человека")
        except RuntimeError as exc:
            check("мастер" in str(exc), f"понятная причина: {exc}")
        e.vps_forget(vid)
        check(not e.vps_view(), "сервер убирается из программы")
        scenario["lines"] = ["PULT_STEP:packages", "PULT_ERROR:port"]
        try:
            e.vps_setup("203.0.113.11", 22, "root")
            check(False, "ошибка на сервере должна дойти до человека")
        except RuntimeError as exc:
            check("443" in str(exc), f"понятная причина: {exc}")
        scenario["lines"] = []
        try:
            e.vps_setup("203.0.113.12", 22, "root")
            check(False, "неверный пароль должен давать понятную ошибку")
        except RuntimeError as exc:
            check("пароль" in str(exc), f"понятная причина: {exc}")
    finally:
        engmod.vps.start = orig_start
        engmod.vps.askpass_helper = _ah
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


@case("Сборки: установщик, портативная версия и исходники")
def t_build():
    app = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    build = os.path.join(app, "build")
    if not os.path.isdir(build):
        return  # в установленной или портативной программе сборщика нет — это нормально
    import re as _re
    import struct
    for name in ("launcher.cs", "installer.cs"):
        with open(os.path.join(build, name), encoding="utf-8") as f:
            code = f.read()
        # штатный компилятор Windows (.NET Framework 4) понимает только C# 5
        bad = [m for m in ('$"', "?.", "nameof(", "=> ") if m in code]
        check(not bad, f"{name}: возможности новее C# 5 не соберутся штатным компилятором: {bad}")
        check(code.count("{") == code.count("}"), f"{name}: непарные фигурные скобки")
    with open(os.path.join(build, "installer.cs"), encoding="utf-8") as f:
        code = f.read()
    check("%VERSION%" in code and "/uninstall" in code and '"app.zip"' in code and "data\\\\" in code,
          "установщик: версия, удаление, встроенный архив и защита папки data")
    check("Substring(top.Length)" in code and "Substring(8)" not in code,
          "установщик отрезает имя корневой папки архива по её длине, а не числом")
    with open(os.path.join(build, "build.ps1"), "rb") as f:
        raw = f.read()
    check(raw.startswith(b"\xef\xbb\xbf"), "build.ps1 нужен с BOM, иначе Windows PowerShell испортит русские имена файлов")
    text = raw.decode("utf-8-sig")
    for ref in _re.findall(r"'([^']+\.(?:cs|manifest|py|bat|md|ico))'", text):
        if "\\" in ref or ref in ("main.py", "check.py", "field_check.py", "update_from_zip.py", "full_check.py",
                                   "start.bat", "Проверка.bat", "Проверка новых функций.bat", "Сбор ошибок.bat", "Обновить.bat",
                                   "Полная проверка.bat", "README.md",
                                   "AI_GUIDE.md"):
            path = os.path.join(app, *ref.split("\\")) if not ref.endswith((".cs", ".manifest")) else os.path.join(build, ref)
            check(os.path.exists(path), f"build.ps1 ссылается на несуществующий файл: {ref}")
    check(os.path.isfile(os.path.join(app, "Собрать.bat")), "нет Собрать.bat")
    # сборка APK на компьютере пользователя: меню, скрипт Android и запуск из «Собрать.bat»
    for name in ("build.ps1", "build-all.ps1", "build-android.ps1"):
        with open(os.path.join(build, name), "rb") as f:
            raw = f.read()
        text = raw.decode("utf-8-sig")
        check(raw.startswith(b"\xef\xbb\xbf") and b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""),
              f"{name}: нужен BOM и переводы строк Windows")
        for a, b in ("{}", "()", "[]"):
            check(text.count(a) == text.count(b), f"{name}: непарные скобки {a}{b}")
    with open(os.path.join(build, "build-all.ps1"), encoding="utf-8-sig") as f:
        menu = f.read()
    check("'build.ps1'" in menu and "'build-android.ps1'" in menu, "меню сборки запускает обе сборки")
    with open(os.path.join(app, "Собрать.bat"), "rb") as f:
        bat = f.read()
    check(bat.isascii() and b"build-all.ps1" in bat, "Собрать.bat — только латиница (иначе cmd путает кодировку) и меню")
    with open(os.path.join(build, "build-android.ps1"), encoding="utf-8-sig") as f:
        andr = f.read()
    check("/XD keystore build .gradle libs" in andr and "GRADLE_USER_HOME" in andr and "IsAscii" in andr,
          "сборка APK: ключ и ядро не затираются, Gradle и SDK — в папке без русских букв")
    with open(os.path.join(app, "ui", "icons", "app.ico"), "rb") as f:
        head = f.read(6 + 16 * 16)
    _, kind, count = struct.unpack("<HHH", head[:6])
    sizes = {head[6 + 16 * i] or 256 for i in range(count)}
    check(kind == 1 and {16, 32, 48, 256} <= sizes, f"значок программы: {sizes}")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        open(os.path.join(tmp, "VedomyjVPN.exe"), "w").close()
        check(autostart.command(tmp) == f'"{os.path.join(tmp, "VedomyjVPN.exe")}" --autostart',
              "в сборке автозапуск должен идти через VedomyjVPN.exe")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Поделиться: QR-код, файл настроек и защита от чужих значений")
def t_share():
    import hashlib
    # эталоны проверены сторонним декодером QR при разработке — код должен получаться бит в бит таким же
    for text, size, want in (("https://example.com/sub/abc123", 29, "5b6b233fa4bbf4c1"),
                             ("tg://socks?server=192.168.1.20&port=10808", 29, "df8d637711bbf806")):
        m = qr.make(text)
        got = hashlib.sha256("".join("1" if v else "0" for row in m for v in row).encode()).hexdigest()[:16]
        check(len(m) == size and got == want, f"QR-код для {text[:20]}… получился не таким: {len(m)}, {got}")
    big = qr.make("x" * 2000)
    check(101 <= len(big) <= 177 and (len(big) - 17) % 4 == 0, f"размер большого QR-кода: {len(big)}")
    try:
        qr.make("x" * 5000)
        check(False, "слишком длинный текст должен давать понятную ошибку")
    except qr.QrTooLong:
        pass
    svg = qr.to_svg(qr.make("hi"))
    check(svg.startswith("<svg") and 'fill="#fff"' in svg and "<script" not in svg, "SVG QR-кода")

    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    tmp2 = tempfile.mkdtemp(prefix="pult-selftest-")
    a = b = None
    try:
        a = make_engine(tmp)
        a.startup()
        a.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        a.add_servers("trojan://pw@vps.example:443?sni=vps.example#VPS")
        a.settings.update(mode="vpn", proxy_list="example.org\n", game_mode=True, byedpi_role="main",
                          byedpi_strategy="--disorder 1", dpi_custom="example.net", geo_update_hours=72.0)
        data = json.loads(json.dumps(a.export_settings()))
        check("subscriptions" not in data and "servers" not in data, "без галочки подписки не должны попадать в файл")
        check("hwid" not in json.dumps(data).lower() and "socks_port" not in data["settings"],
              "в файл не должны попадать ключ устройства и порты")
        full = json.loads(json.dumps(a.export_settings(True, True)))
        check(full["subscriptions"][0]["url"].endswith("/sub") and full["servers"], "подписки и серверы по галочке")

        b = make_engine(tmp2)
        b.startup()
        parsed = share.parse(full)
        b.import_settings(parsed)
        sb = b.settings
        check(sb["mode"] == "vpn" and sb["game_mode"] and sb["byedpi_role"] == "main" and sb["geo_update_hours"] == 72.0
              and "example.org" in sb["proxy_list"] and sb["dpi_custom"] == "example.net",
              "настройки из файла не применились")
        check(len(sb["subscriptions"]) == 1 and len(b.servers) >= 4, "подписка и сервер из файла не добавились")

        evil = {"format": share.FORMAT, "settings": {
            "mode": "evil", "geo_update_hours": -5, "ping_host": "a b; rm", "byedpi_strategy": "--x & calc",
            "zapret_strategy": "..\\..\\x", "socks_port": 80, "allow_lan": True, "hwid": "x", "autopilot": "yes",
            "ru_direct": False},
            "subscriptions": [{"url": "file:///etc/passwd"}, {"url": "happ://crypt4/xx"}], "servers": ["a\nb", 5]}
        p = share.parse(evil)
        check(p["settings"] == {"ru_direct": False} and not p["subscriptions"] and not p["servers"],
              f"чужой файл: должны пройти только правильные значения: {p['settings']}")
        for bad in ({"format": "other"}, [], "text", None):
            try:
                share.parse(bad)
                check(False, "не файл настроек должен отклоняться")
            except ValueError:
                pass

        items = {i["id"]: i for i in b.share_items()}
        sub_id = "sub:" + sb["subscriptions"][0]["id"]
        check(sub_id in items and not items["tg_lan"]["ready"], f"список для QR: {list(items)}")
        check(b.share_text(sub_id).endswith("/sub"), "QR подписки")
        try:
            b.share_text("tg_lan")
            check(False, "без доступа из сети QR для Telegram не должен строиться")
        except RuntimeError:
            pass
        b.settings["allow_lan"] = True
        orig_lan = netutil.lan_ip
        netutil.lan_ip = lambda: "192.168.1.20"
        try:
            b.ensure_lan_credentials()
            sb = b.settings
            check(len(sb["lan_pass"]) == 8 and b.share_text("tg_lan") ==
                  f"tg://socks?server=192.168.1.20&port={sb['lan_socks_port']}&user=pult&pass={sb['lan_pass']}",
                  "QR для Telegram на телефоне должен быть с логином и паролем")
            cfg = xray.build_run_config(b.servers[0], sb, {"socks": 1, "http": 2, "health": 3, "api": 4},
                                        "x.log", False)
            ins = {i["tag"]: i for i in cfg["inbounds"]}
            check(ins["socks-in"]["listen"] == "127.0.0.1" and ins["lan-socks-in"]["listen"] == "0.0.0.0"
                  and ins["lan-socks-in"]["settings"]["accounts"][0]["pass"] == sb["lan_pass"]
                  and ins["lan-http-in"]["settings"]["accounts"], "вход для сети должен быть с паролем, свой — без")
            sb["lan_auth"] = False
            cfg = xray.build_run_config(b.servers[0], sb, {"socks": 1, "http": 2, "health": 3, "api": 4}, "x.log", False)
            check("accounts" not in {i["tag"]: i for i in cfg["inbounds"]}["lan-socks-in"]["settings"],
                  "без галочки пароль не нужен")
            check(b.share_text("tg_lan").endswith(f"port={sb['lan_socks_port']}"), "QR без пароля")
        finally:
            netutil.lan_ip = orig_lan
    finally:
        for e in (a, b):
            try:
                e.shutdown()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(tmp2, ignore_errors=True)


@case("Проблемы: жёлтый значок появляется и пропадает, отчёт без секретов")
def t_problems():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        e = make_engine(tmp)
        e.startup()
        e.settings["subscriptions"].append({"id": "x1", "name": "", "url": "http://127.0.0.1:1/secret-token",
                                            "title": "", "usage": {}, "last_update": 0})
        try:
            e.update_subscription("x1")
        except Exception:
            pass
        check("sub:x1" in e.problems, "ошибка подписки не попала в проблемы")
        report = e.problem_report()
        check("secret-token" not in report, "в отчёте видна ссылка на подписку")
        e.remove_subscription("x1")
        check("sub:x1" not in e.problems, "проблема не снялась после удаления подписки")
        e.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Настройки: переход со старой версии, сохранение и HWID")
def t_settings():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        os.makedirs(os.path.join(tmp, "data"))
        with open(os.path.join(tmp, "data", "settings.json"), "w", encoding="utf-8") as f:
            json.dump({"subscription_url": f"http://127.0.0.1:{WEB}/sub"}, f)
        e = make_engine(tmp)
        e.startup()
        check(len(e.settings["subscriptions"]) == 1, "старая подписка не перенеслась")
        hwid = e.settings["hwid"]
        check(len(hwid) == 32, "HWID не создан")
        e.save()
        e2 = make_engine(tmp)
        check(e2.settings["hwid"] == hwid, "HWID должен быть постоянным")
        e.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Интерфейс (API): защита и действия")
def t_api():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        e = make_engine(tmp)
        e._raw_notify = ui.notify
        ui.engine = e
        port = ui.start()
        e.startup()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for hdrs in ({}, {"X-Token": "bad"}, {"X-Token": "tok", "Host": "evil.com"}):
            try:
                opener.open(urllib.request.Request(f"http://127.0.0.1:{port}/api/state", headers=hdrs), timeout=5)
                raise AssertionError(f"запрос без доступа прошёл: {hdrs}")
            except urllib.error.HTTPError as exc:
                check(exc.code == 403, "ожидался отказ 403")

        def call(action, **args):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/action", headers={"X-Token": "tok"},
                                         data=json.dumps({"action": action, "args": args}).encode())
            return json.loads(opener.open(req, timeout=10).read())

        check(not call("add_sub", url="happ://crypt3/x")["ok"], "зашифрованная ссылка должна отклоняться сразу")
        check(call("add_sub", url=f"http://127.0.0.1:{WEB}/sub")["ok"], "добавление подписки")
        wait_idle(e)
        check(call("set_ui", lang="en")["ok"] and i18n.lang() == "en", "переключение языка")
        r = call("unknown_action")
        check(not r["ok"] and r["error"] == "Unknown action.", "ошибки должны переводиться на английский")
        call("set_ui", lang="ru")
        check(call("set_ui", theme="auto")["ok"] and e.settings["theme"] == "auto", "тема «как в Windows» сохраняется")
        call("set_ui", theme="<b>x</b>")
        check(e.settings["theme"] == "auto", "чужое значение темы не сохраняется")
        call("set_ui", theme="dark")
        r = call("export_settings")
        check(r["ok"] and r["result"]["format"] == share.FORMAT, "сохранение файла настроек")
        check(not call("import_preview", data={"format": "x"})["ok"], "чужой файл должен отклоняться")
        r = call("import_preview", data=r["result"])
        check(r["ok"] and r["result"]["settings"] > 5, "проверка файла настроек")
        r = call("share_qr", id="sub:" + e.settings["subscriptions"][0]["id"])
        check(r["ok"] and r["result"]["svg"].startswith("<svg"), "QR-код подписки")
        check(not call("share_qr", id="tg_lan")["ok"], "QR для Telegram без доступа из сети")
        # свои маршруты и прокси: неверное отклоняется, пароль не возвращается в интерфейс
        check(not call("service_route", name="TikTok", target="server:nope")["ok"], "выбор несуществующего сервера")
        check(not call("route_site", host="не сайт", target="proxy")["ok"], "неверный адрес сайта")
        check(not call("add_proxy", url="vless://u@h.example:443")["ok"], "ссылка на сервер — не прокси")
        r = call("add_proxy", url="socks5://me:top-secret@192.0.2.10:1080", name="Тест")
        check(r["ok"] and "top-secret" not in json.dumps(r), "добавление прокси без пароля в ответе")
        wait_idle(e)
        check(call("route_site", host="example.com", target=f"custom:{r['result']['id']}", exact=True)["ok"], "сайт через прокси")
        st = json.loads(opener.open(urllib.request.Request(f"http://127.0.0.1:{port}/api/state",
                                                          headers={"X-Token": "tok"}), timeout=5).read())
        check("top-secret" not in json.dumps(st) and st["routes"]["sites"][0]["site"] == "example.com",
              "состояние: маршрут сайта есть, пароля нет")
        check(call("remove_proxy", id=r["result"]["id"])["ok"] and not e.settings["routes"], "удаление прокси")
        # сохранение настроек при включённом VPN: применяется переподключением, смена портов — тоже
        wait_idle(e)
        check(call("toggle")["ok"], "подключение")
        wait_idle(e)
        check(e.connected, "VPN включён")
        r = call("save_settings", ping_host="www.gstatic.com", autopilot=False)
        check(r["ok"], f"сохранение настроек при включённом VPN: {r}")
        wait_idle(e)
        check(e.connected and not e.settings["autopilot"], "настройки применились, VPN включён")
        new_socks, new_http = netutil.find_free_ports(2, 37100)
        r = call("save_settings", socks_port=new_socks, http_port=new_http)
        check(r["ok"], f"смена портов при включённом VPN: {r}")
        wait_idle(e)
        check(e.connected and e.settings["socks_port"] == new_socks and e.settings["http_port"] == new_http,
              "порты сменились, VPN снова включён")
        check(call("toggle")["ok"], "отключение")
        wait_idle(e)
        for name in ("index.html", "app.js", "i18n.js", "style.css", "icons/monogram.svg"):  # единственная иконка
            body = opener.open(f"http://127.0.0.1:{port}/{name}", timeout=5).read()
            check(len(body) > 100, f"файл интерфейса {name} не отдаётся")
        # пин-код на окно: без него — ни настроек, ни действий; перебор тормозится
        def state():
            return json.loads(opener.open(urllib.request.Request(f"http://127.0.0.1:{port}/api/state",
                                                                 headers={"X-Token": "tok"}), timeout=5).read())
        check(not call("pin_set", pin="12ab")["ok"], "пин-код — только цифры")
        # пин как значение-строка нигде не лежит (просто цифры «2468» могут случайно оказаться внутри времени проверки)
        check(call("pin_set", pin="2468", minutes=5)["ok"] and e.settings["pin_hash"] and '"2468"' not in json.dumps(e.settings),
              "пин-код хранится только хешем")
        ui.lock_window()
        st = state()
        check(st.get("locked") and "subscriptions" not in st and "servers" not in st, f"заблокировано: {list(st)}")
        check(not call("toggle")["ok"] and not call("export_settings")["ok"], "действия без пин-кода не работают")
        check(not call("unlock", pin="1111")["ok"], "неверный пин-код")
        check(call("unlock", pin="2468")["ok"] and "servers" in state(), "верный пин-код открывает окно")
        check(not call("pin_remove", old="0000")["ok"], "снять пин-код можно только зная его")
        ui.lock_window()
        for _ in range(5):
            call("unlock", pin="0000")
        r = call("unlock", pin="2468")
        check(not r["ok"] and "Слишком много" in r["error"], f"перебор тормозится: {r}")
        ui._pin_wait_until = 0
        check(call("unlock", pin="2468")["ok"] and call("pin_remove", old="2468")["ok"] and not ui.pin_set(), "пин-код снят")
        e.shutdown()
        ui.stop()
    finally:
        i18n.set_lang("ru")
        shutil.rmtree(tmp, ignore_errors=True)


@case("Обновление из архива поверх старой версии: подписки и настройки остаются")
def t_update_zip():
    import subprocess
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        app = os.path.join(tmp, "Мой VPN")  # старая версия: код, данные с подпиской, ядро
        os.makedirs(os.path.join(app, "pult"))
        os.makedirs(os.path.join(app, "data"))
        os.makedirs(os.path.join(app, "bin"))
        shutil.copy(os.path.join(APP_DIR, "update_from_zip.py"), app)
        with open(os.path.join(app, "pult", "__init__.py"), "w", encoding="utf-8") as f:
            f.write('APP_VERSION = "1.0.0"\n')
        with open(os.path.join(app, "main.py"), "w", encoding="utf-8") as f:
            f.write("old\n")
        secret = {"subscriptions": [{"url": "https://sub.example/s/SECRET-TOKEN"}], "mode": "smart"}
        with open(os.path.join(app, "data", "settings.json"), "w", encoding="utf-8") as f:
            json.dump(secret, f)
        with open(os.path.join(app, "bin", "xray.exe"), "wb") as f:
            f.write(b"core")
        # новый архив: код другой версии, а ещё «чужие» данные и попытки выйти за папку — их брать нельзя
        zpath = os.path.join(tmp, "VedomyjVPN-9.9.9.zip")
        with zipfile.ZipFile(zpath, "w") as z:
            z.writestr("VedomyjVPN/pult/__init__.py", 'APP_VERSION = "9.9.9"\n')
            z.writestr("VedomyjVPN/main.py", "new\n")
            z.writestr("VedomyjVPN/ui/app.js", "// new ui\n")
            z.writestr("VedomyjVPN/data/settings.json", "{}")
            z.writestr("VedomyjVPN/bin/xray.exe", "evil")
            z.writestr("VedomyjVPN/../escape.txt", "x")
        # «работающая программа»: её надо закрыть перед заменой файлов (через её же интерфейс, с токеном)
        quit_seen = []

        class FakeUI(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                ok = self.headers.get("X-Token") == "tok" and not quit_seen
                self.send_response(200 if ok else 403)
                self.end_headers()

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                if self.headers.get("X-Token") == "tok" and body.get("action") == "quit":
                    quit_seen.append(True)
                self.send_response(200)
                self.end_headers()
                if quit_seen:
                    threading.Thread(target=srv.shutdown, daemon=True).start()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeUI)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with open(os.path.join(app, "data", "ui.json"), "w", encoding="utf-8") as f:
            json.dump({"port": srv.server_address[1], "token": "tok"}, f)
        r = subprocess.run([sys.executable, os.path.join(app, "update_from_zip.py"), zpath, "--yes", "--no-start"],
                   capture_output=True, text=True, encoding="utf-8", timeout=60)
        srv.server_close()
        check(r.returncode == 0, f"обновление: {r.stdout} {r.stderr}")
        check(quit_seen and "Закрываю работающую программу" in r.stdout, f"программа закрыта перед обновлением: {r.stdout}")
        with open(os.path.join(app, "main.py"), encoding="utf-8") as f:
            check(f.read() == "new\n", "код заменён")
        check(os.path.isfile(os.path.join(app, "ui", "app.js")), "новые файлы добавлены")
        with open(os.path.join(app, "data", "settings.json"), encoding="utf-8") as f:
            check(json.load(f) == secret, "подписка и настройки не тронуты")
        os.remove(os.path.join(app, "data", "ui.json"))
        with open(os.path.join(app, "bin", "xray.exe"), "rb") as f:
            check(f.read() == b"core", "ядро не тронуто")
        check(not os.path.exists(os.path.join(tmp, "escape.txt")), "из папки программы не выйти")
        backups = os.listdir(os.path.join(app, "data", "backups"))
        check(len(backups) == 1 and os.path.isfile(os.path.join(app, "data", "backups", backups[0], "settings.json")),
              "копия настроек перед обновлением")
        check("1.0.0" in r.stdout and "9.9.9" in r.stdout and "SECRET-TOKEN" not in r.stdout, "понятный вывод без ссылок")
        # чужой архив не трогает ничего
        bad = os.path.join(tmp, "VedomyjVPN-bad.zip")
        with zipfile.ZipFile(bad, "w") as z:
            z.writestr("other/readme.txt", "x")
        r = subprocess.run([sys.executable, os.path.join(app, "update_from_zip.py"), bad, "--yes", "--no-start"],
                   capture_output=True, text=True, encoding="utf-8", timeout=60)
        check(r.returncode == 1 and "не подходит" in r.stdout, f"чужой архив: {r.stdout}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("1.35 Установка обновления «всё или ничего»: битый файл, занятый файл, лишние старые файлы, установщик из архива")
def t_update_atomic():
    from pult import apply_update as au
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        app = os.path.join(tmp, "app")

        def old_app():
            shutil.rmtree(app, ignore_errors=True)
            for rel, text in (("main.py", "old = 1\n"), ("pult/__init__.py", 'APP_VERSION = "1.0.0"\n'),
                              ("pult/engine.py", "old = 1\n"), ("pult/gone_module.py", "x = 1\n"),
                              ("pult/__pycache__/engine.cpython-312.pyc", "pyc"), ("ui/index.html", "old"),
                              ("ui/app.js", "old"), ("ui/old.css", "old"), ("data/settings.json", "{}"),
                              ("bin/xray.exe", "core"), ("Мой файл.txt", "мой")):
                path = os.path.join(app, *rel.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)

        def read(rel):
            with open(os.path.join(app, *rel.split("/")), encoding="utf-8") as f:
                return f.read()
        new = [("main.py", b"new = 1\n"), ("pult/__init__.py", b'APP_VERSION = "2.0.0"\n'), ("pult/engine.py", b"new = 2\n"),
               ("pult/apply_update.py", open(au.__file__, "rb").read()), ("ui/index.html", b"new"), ("ui/app.js", b"new"),
               ("data/settings.json", b"EVIL"), ("bin/xray.exe", b"EVIL"), ("../escape.txt", b"x")]
        old_app()
        n = au.replace_files(app, new)
        check(n == 6 and read("main.py") == "new = 1\n" and read("pult/engine.py") == "new = 2\n", f"файлы заменены: {n}")
        check(not os.path.exists(os.path.join(app, "pult", "gone_module.py")) and not os.path.exists(os.path.join(app, "ui", "old.css")),
              "файлы прежней версии, которых нет в новой, удалены")
        check(not os.path.isdir(os.path.join(app, "pult", "__pycache__")), "старые скомпилированные копии удалены")
        check(read("data/settings.json") == "{}" and read("bin/xray.exe") == "core" and read("Мой файл.txt") == "мой"
              and not os.path.exists(os.path.join(tmp, "escape.txt")), "данные, ядро и свои файлы не тронуты")
        check(not [x for x in os.listdir(os.path.join(app, "pult")) if x.startswith(".upd-")], "временных файлов не осталось")
        # битый .py в архиве — не тронуто ничего
        old_app()
        try:
            au.replace_files(app, new[:2] + [("pult/engine.py", b"def broken(:\n")] + new[3:])
            check(False, "битый файл должен отклоняться")
        except au.InstallError as exc:
            check("engine.py" in str(exc), f"битый файл: {exc}")
        check(read("main.py") == "old = 1\n" and os.path.exists(os.path.join(app, "pult", "gone_module.py")),
              "после битого архива программа прежняя")
        # файл не заменить (на его месте папка — как «занят») — уже заменённые возвращаются
        old_app()
        os.remove(os.path.join(app, "ui", "app.js"))
        os.makedirs(os.path.join(app, "ui", "app.js", "x"))
        try:
            au.replace_files(app, new)
            check(False, "незаменяемый файл должен давать ошибку")
        except au.InstallError as exc:
            check("как было" in str(exc), f"ошибка замены: {exc}")
        check(read("main.py") == "old = 1\n" and read("pult/engine.py") == "old = 1\n" and read("ui/index.html") == "old",
              "откат: ни одного файла новой версии")
        check(not os.path.exists(os.path.join(app, "pult", "apply_update.py")), "новые файлы откатаны (удалены)")
        # неполный архив (нет pult/engine.py) — лишние файлы pult не удаляются
        old_app()
        au.replace_files(app, [("pult/extra.py", b"x = 1\n")])
        check(os.path.exists(os.path.join(app, "pult", "gone_module.py")), "неполный архив ничего не удаляет")
        # «Обновить.bat» берёт установщик из архива: старый установщик в программе — новый из архива
        old_app()
        shutil.copy(os.path.join(APP_DIR, "update_from_zip.py"), app)
        zpath = os.path.join(tmp, "Enigma-2.0.0.zip")
        with zipfile.ZipFile(zpath, "w") as z:
            for rel, data in new:
                if not rel.startswith(".."):
                    z.writestr("Enigma/" + rel, data)
            z.writestr("Enigma/update_from_zip.py", open(os.path.join(APP_DIR, "update_from_zip.py"), "rb").read())
        r = subprocess.run([sys.executable, os.path.join(app, "update_from_zip.py"), zpath, "--yes", "--no-start"],
                           capture_output=True, text=True, encoding="utf-8", timeout=60)
        check(r.returncode == 0 and read("pult/engine.py") == "new = 2\n", f"обновление архивом: {r.stdout} {r.stderr}")
        check(not os.path.exists(os.path.join(app, "pult", "gone_module.py")), "установщик из архива удалил старые файлы")
        # скачанное обновление (data/update/files) ставится тем же способом
        old_app()
        files = os.path.join(app, "data", "update", "files")
        for rel, data in new[:6]:
            path = os.path.join(files, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
        with open(os.path.join(app, "data", "update", "ready.json"), "w") as f:
            json.dump({"version": "2.0.0"}, f)
        check(au.apply(app) == "2.0.0" and read("pult/engine.py") == "new = 2\n"
              and not os.path.exists(os.path.join(app, "pult", "gone_module.py")), "скачанное обновление встало")
        # не встало — версия прежняя, записка для журнала
        old_app()
        os.makedirs(os.path.join(files, "pult"))
        with open(os.path.join(files, "pult", "engine.py"), "wb") as f:
            f.write(b"def broken(:\n")
        with open(os.path.join(app, "data", "update", "ready.json"), "w") as f:
            json.dump({"version": "2.0.0"}, f)
        check(au.apply(app) == "" and read("pult/engine.py") == "old = 1\n"
              and os.path.isfile(os.path.join(app, "data", "update-failed.txt")), "битое скачанное обновление не встало, записка есть")
        # 1.35.1: порядок в папке — старые архивы, дубли с испорченными именами, кэши, «Монстр»; своё не трогается
        old_app()
        garbled = "Обновить.bat".encode("utf-8").decode("cp437")
        junk = {garbled: "x", "VedomyjVPN-Enigma-1.34.3 (1).zip": "z", "Enigma-1.34.0-beta.zip": "z",
                "Enigma-2.0.0.zip": "z", "Enigma-9.0.0.zip": "z", "Enigma-lists-2026-12-01.zip": "z",
                "VedomyjVPN-1.33.0-android-1.30.0-beta.zip": "z", "мой архив.zip": "z", "заметки.txt": "мои",
                ".gitignore": "x", ".github/workflows/a.yml": "x", ".ruff_cache/x": "x", "__pycache__/x.pyc": "x",
                "extras/monster-adblock/manifest.json": "{}", "dist/Enigma-1.0-setup.exe": "x",
                "data/reports/old-check.txt": "отчёт", "Обновить.bat": "bat"}
        for rel, text in junk.items():
            path = os.path.join(app, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        au.replace_files(app, new + [("Обновить.bat", b"bat")])
        left = set(os.listdir(app))
        check(not left & {garbled, "VedomyjVPN-Enigma-1.34.3 (1).zip", "Enigma-1.34.0-beta.zip", ".gitignore", ".github",
                          ".ruff_cache", "__pycache__", "extras"}, f"мусор убран: {sorted(left)}")
        check({"Enigma-2.0.0.zip", "Enigma-9.0.0.zip", "Enigma-lists-2026-12-01.zip", "VedomyjVPN-1.33.0-android-1.30.0-beta.zip",
               "мой архив.zip", "заметки.txt", "dist", "Обновить.bat"} <= left, f"своё и нужное на месте: {sorted(left)}")
        olds = [d for d in os.listdir(os.path.join(app, "data", "backups")) if d.startswith("old-files-")]
        check(len(olds) == 1 and os.path.isfile(os.path.join(app, "data", "backups", olds[0], "extras", "monster-adblock",
                                                             "manifest.json")), "«Монстр» — в копии, не потерян")
        rep = au.LAST.get("report", "")
        check(rep and os.path.dirname(rep) == os.path.join(app, "Отчёты"), f"отчёт об обновлении в «Отчётах»: {rep}")
        with open(rep, encoding="utf-8") as f:
            text = f.read()
        check("1.0.0" in text and "2.0.0" in text and "всё правильно" in text and "extras" in text
              and "pult/gone_module.py" in text, f"в отчёте видно, что сделано: {text}")
        os.makedirs(os.path.join(app, ".git"))
        with open(os.path.join(app, ".gitignore"), "w") as f:
            f.write("x")
        au.replace_files(app, new)
        check(os.path.isfile(os.path.join(app, ".gitignore")), "в git-репозитории файлы разработки не трогаются")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Скорость: страница метрик без счётчиков — один раз сверяемся старым способом и переходим на него")
def t_metrics_cross():
    import types
    from . import engine as engine_mod
    from . import xray as xray_mod
    E = engine_mod.Engine
    logs, calls = [], []
    fake = types.SimpleNamespace(METRICS_EMPTY_CHECK=E.METRICS_EMPTY_CHECK, METRICS_GIVE_UP=E.METRICS_GIVE_UP,
                                 _metrics_empty=0, _metrics_crossed=False, _metrics_fail=0,
                                 ports={"api": 1}, paths=None, proc=types.SimpleNamespace(exe=None), log=logs.append)
    real = xray_mod.query_stats
    old_stats = {"proxy": {"uplink": 10, "downlink": 5000}}
    xray_mod.query_stats = lambda *a, **k: calls.append(1) or old_stats
    try:
        empty = {"proxy": {"uplink": 0, "downlink": 0}}
        for _ in range(E.METRICS_EMPTY_CHECK - 1):
            check(E._metrics_cross(fake, empty) == empty, "ноль до сверки должен возвращаться как есть")
        check(not calls, "сверка раньше времени")
        check(E._metrics_cross(fake, empty) == old_stats, "после сверки — счётчики старого способа")
        check(fake._metrics_fail == E.METRICS_GIVE_UP and logs, "не перешли на старый способ")
        for _ in range(E.METRICS_EMPTY_CHECK * 2):
            E._metrics_cross(fake, empty)
        check(len(calls) == 1, "сверка должна быть одна за запуск ядра")
        fake2 = types.SimpleNamespace(**{**vars(fake), "_metrics_empty": 7, "_metrics_crossed": False, "_metrics_fail": 0})
        check(E._metrics_cross(fake2, old_stats) == old_stats and fake2._metrics_empty == 0, "трафик есть — счёт сбрасывается")
    finally:
        xray_mod.query_stats = real


@case("Свой протокол закрыли: «!» с кнопкой «Сменить диалект»; «сам менять диалект» — по ключу, не чаще раза в сутки")
def t_proto_rotate():
    from pult import dialect
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.settings["exp_proto"] = True
        d, uid, pw = dialect.make(), "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab", vps.xdns_password()
        enc = f"mlkem768x25519plus.random.0rtt.{d['encPad']}.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf"
        res = vps.parse_proto_result(f"8080|8880|3478|{d['hop']}|26.11.9|{enc}|8443|3479|{'ab' * 32}")
        e.add_servers("\n".join(l for _k, l in vps.make_proto_links("203.0.113.10", res, uid, d, pw, "VPS · Свой протокол")))
        e.add_servers("vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@198.51.100.7:443?type=tcp&security=reality&pbk="
                      "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq&sid=ab&sni=example.com#Other")
        e.settings["vps_hosts"] = [{"id": "v1", "name": "VPS", "host": "203.0.113.10", "port": 22, "user": "root",
                                    "proto": {"port": 8080}}]
        mine = [x for x in e.servers if dialect.is_vproto(x)]
        other = next(x for x in e.servers if not dialect.is_vproto(x))
        check(len(mine) == 5, f"пять вариантов своего протокола: {len(mine)}")
        for x in mine:
            x.result = {"ok": False, "error": "нет ответа"}
        other.result = {"ok": False}
        e.proto_watch()
        check("proto_blocked" not in e.problems, "другие серверы тоже не работают — это не блокировка протокола, а нет интернета")
        other.result = {"ok": True, "ping_ms": 50}
        e.proto_watch()
        p = e.problems.get("proto_blocked") or {}
        check(p.get("action", {}).get("act") == "proto_rotate", f"«!» с кнопкой «Сменить диалект»: {p}")
        calls = []
        e.vps_proto = lambda vid: calls.append(vid) or "VPS · Свой протокол"
        e.settings["proto_auto_rotate"] = True
        e.proto_watch()  # входа по ключу нет — сам не меняет (окно с паролем без человека — нельзя)
        time.sleep(0.3)
        check(not calls and "proto_blocked" in e.problems, "без входа по ключу сам не меняет — только «!»")
        e.settings["vps_hosts"][0]["key"] = "k1"
        e.resolve("proto_blocked")
        e.proto_watch()
        for _ in range(50):
            if calls:
                break
            time.sleep(0.1)
        check(calls == ["v1"] and e.settings["vps_hosts"][0].get("proto_rotated"), f"по ключу — сам ставит новый диалект: {calls}")
        e.proto_watch()
        time.sleep(0.3)
        check(len(calls) == 1 and "proto_blocked" in e.problems, "второй раз за сутки — не сам, а «!»")
        check(e.proto_rotate() == "VPS · Свой протокол" and len(calls) == 2 and "proto_blocked" not in e.problems,
              "кнопка «Сменить диалект» меняет его сразу")
        mine[3].result = {"ok": True, "ping_ms": 80}
        e.proto_watch()
        check("proto_blocked" not in e.problems, "хоть один вариант работает — всё в порядке")
        try:
            e.proto_rotate()
            check(False, "когда протокол работает, кнопка ничего не меняет")
        except RuntimeError:
            pass
        # «16 КБ»: TCP-варианты замерзают (проверка ставит cut), QUIC того же сервера — нет: «Авто» берёт QUIC
        e.settings["proto_auto_rotate"] = False
        kinds = {dialect.kind(x): x for x in mine}
        for k, x in kinds.items():
            x.result = {"ok": True, "ping_ms": 60 if k != "quic" else 90, "speed_mbps": 50}
            if k in ("tcp", "http", "https"):
                x.result["cut"] = True
        other.result = {"ok": False}
        best = e.ranked_pool()[0]
        check(dialect.kind(best) in ("quic", "udp"), f"при заморозке TCP первым идёт UDP-вариант, а не TCP: {dialect.kind(best)}")
        e.settings["exp_proto"] = False
        for x in mine:
            x.result = {"ok": False}
        other.result = {"ok": True, "ping_ms": 50}
        e.proto_watch()
        check("proto_blocked" not in e.problems, "эксперимент выключен — ничего")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Настройки: сохранение из нескольких потоков сразу и повтор, если файл на миг занят")
def t_settings_save_race():
    import threading
    from . import settings as settings_mod
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    try:
        st = settings_mod.Settings(os.path.join(tmp, "settings.json"))
        st["encrypt_data"] = False
        errors = []

        def worker(n):
            try:
                for i in range(30):
                    st[f"race_{n}"] = i
                    st.save()
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        check(not errors, "сохранение из потоков упало: " + "; ".join(errors[:3]))
        data = json.load(open(st.path, encoding="utf-8"))
        check(all(data.get(f"race_{n}") == 29 for n in range(6)), "в файле не последнее состояние")
        check(not [f for f in os.listdir(tmp) if f.endswith(".tmp")], "остались временные файлы")
        # файл занят два раза подряд (как антивирус) — сохранение всё равно проходит
        real, calls = os.replace, []

        def busy(a, b):
            calls.append(1)
            if len(calls) <= 2:
                raise PermissionError(32, "busy")
            return real(a, b)
        settings_mod.os.replace = busy
        try:
            st["after_busy"] = True
            st.save()
        finally:
            settings_mod.os.replace = real
        check(json.load(open(st.path, encoding="utf-8")).get("after_busy") is True and len(calls) == 3,
              "повтор при занятом файле не сработал")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Расписание и стук в дверь (1.38): диалект дня из секрета, ссылки, смена дня, стук, продление, секреты")
def t_schedule():
    from pult import schedule as sch, vps as v, diagnostics
    key = "00" * 31 + "01"
    r1 = sch.Drbg(bytes.fromhex(key), "x")
    seq = [r1.rnd(1000) for _ in range(5)]
    check(seq == [58, 261, 505, 813, 472] and len(set(seq)) > 1,  # постоянный образец: так же считает телефон
          "поток чисел из секрета непостоянен")
    d0, d1 = sch.dialect_for(key, 20000), sch.dialect_for(key, 20001)
    check(d0 == sch.dialect_for(key, 20000) and d0 != d1, "диалект дня не повторяется или одинаков каждый день")
    check(sch.day_of(20000 * 86400 + 3600) == 20000 and sch.day_of(20000 * 86400 + 3599) == 19999, "граница дня — 01:00 UTC")
    native = "mlkem768x25519plus.native.600s." + "K" * 43
    sc = {"key": key, "uid": "11111111-2222-4333-8444-555555555555", "pw": "abcdefghijklmnop1234", "enc": native,
          "ports": [[40001, 40002, 40003], [41001, 41002, 41003], [42001, 42002, 42003]], "kp": 45555, "until": 20100}
    made = sch.links_for(sc, "203.0.113.5", "Мой VPS", 20000)
    srvs = [links.parse_link(x) for _k, x in made]
    check([k for k, _ in made] == ["tcp", "http", "udp"] and all(x and x.supported for x in srvs)
          and [x.port for x in srvs] == sc["ports"][20000 % 3], f"ссылки дня собраны не так: {[getattr(x, 'port', 0) for x in srvs]}")
    enc = srvs[0].outbound["settings"]["vnext"][0]["users"][0]["encryption"]
    check(enc == f"mlkem768x25519plus.random.600s.{d0['encPad']}." + "K" * 43, "ключ VLESS дня — не в «случайном» виде с паддингом дня")
    check(sch.effective_day(sc, (20200 * 86400) + 7200) == 20100, "после последнего дня ссылки должны остаться на нём")
    ib = sch.server_inbounds(key, sc["uid"], sc["pw"], 20000)
    check([x["tag"] for x in ib] == ["sched-20000-tcp", "sched-20000-http", "sched-20000-udp"]
          and ib[0]["port"] == "__S2T__" and "__DECKEY__" in ib[0]["settings"]["decryption"] and d0["encPad"] in ib[0]["settings"]["decryption"],
          "входы дня на сервере собраны не так")
    # стук: подпись, время, повтор, чужой ключ
    kk, seen = sch.knock_key(key), {}
    pkt = sch.knock_packet(key, t=1000.0, nonce=b"n" * 16)
    check(len(pkt) == sch.KNOCK_LEN and sch.knock_valid(kk, pkt, 1030.0, seen), "верный стук не принят")
    check(not sch.knock_valid(kk, pkt, 1031.0, seen), "повтор того же стука принят")
    check(not sch.knock_valid(kk, sch.knock_packet(key, t=1000.0), 1300.0, {}), "старый стук (5 мин) принят")
    check(not sch.knock_valid(sch.knock_key("ab" * 32), sch.knock_packet(key, t=1000.0), 1000.0, {}), "стук с чужим ключом принят")
    bad = bytearray(sch.knock_packet(key, t=1000.0))
    bad[3] ^= 1
    check(not sch.knock_valid(kk, bytes(bad), 1000.0, {}), "подделанный стук принят")
    check(sch.KNOCK_LEN == 41 and "len(pkt) != 41" in v.KNOCK_DAEMON and "> 120" in v.KNOCK_DAEMON and "> 300" in v.KNOCK_DAEMON,
          "служба стука на сервере проверяет не так, как программа")
    # скрипт сервера
    sc_text = v.sched_script(key, sc["uid"], sc["pw"], knock=True)
    check("vknock" in sc_text and "KNOCKKEY=" + kk.hex() in sc_text and key not in sc_text and sc["pw"] not in sc_text.split("__DAYS__")[0],
          "в скрипт сервера ушёл сам секрет расписания (нужен только ключ стука)")
    check("MODE=renew" in v.sched_script(key, sc["uid"], sc["pw"], renew=True) and "MODE=install" in sc_text, "режим «Продлить» не передан")
    for bad_args in (("zz", sc["uid"], sc["pw"]), (key, "x", sc["pw"]), (key, sc["uid"], "short")):
        try:
            v.sched_script(*bad_args)
            check(False, f"скрипт расписания принял неверные параметры {bad_args[1:]}")
        except (ValueError, v.VpsError):
            pass
    res = v.parse_sched_result("40001,40002,40003,41001,41002,41003,42001,42002,42003|45555|26.11.9|" + native + "|20100|1")
    check(res["ports"] == sc["ports"] and res["kp"] == 45555 and res["knock"] and res["until"] == 20100, "ответ скрипта расписания не разобран")
    for bad_res in ("1,2|3|26|x|1|1", "40001,40002,40003,41001,41002,41003,42001,42002,99999|45555|26.11.9|" + native + "|20100|1"):
        try:
            v.parse_sched_result(bad_res)
            check(False, f"принят неверный ответ {bad_res[:20]}")
        except v.VpsError:
            pass
    # программа: ссылки на сегодня, смена дня с сохранением выбора, «Продлить», секреты не в отчёт
    tmp = tempfile.mkdtemp()
    try:
        e = make_engine(tmp)
        h = {"id": "h1", "name": "VPS-1", "host": "203.0.113.5", "port": 22, "user": "root",
             "sched": dict(sc, until=sch.day_of() + 400, knock=True, links=[], day=None)}
        e.settings["vps_hosts"] = [h]
        real_day = sch.day_of
        try:
            sch.day_of = lambda t=None: 20000
            check(e._sched_refresh() and len(h["sched"]["links"]) == 3, "ссылки расписания не появились")
            first = list(h["sched"]["links"])
            e.settings["last_server_key"] = links.parse_link(first[1]).key
            check(e._sched_host_of(links.parse_link(first[0])) is h, "сервер расписания не узнаётся")
            check(not e._sched_refresh(), "ссылки пересобираются без смены дня")
            sch.day_of = lambda t=None: 20001
            check(e._sched_refresh(), "новый день — ссылки не сменились")
            now = h["sched"]["links"]
            mine = [x for x in e.settings["manual_links"] if x in first or x in now]
            check(mine == now and e.settings["last_server_key"] == links.parse_link(now[1]).key,
                  "старые ссылки не убраны или выбор сервера потерялся при смене дня")
            h["sched"]["until"] = 20010
            e._sched_problems()
            check("sched_renew" in {p["key"] for p in e.problems_list()}, "нет напоминания «Продлить»")
            check("sched_renew" in e.PROBLEM_ACTIONS, "кнопки «Продлить» нет")
        finally:
            sch.day_of = real_day
        sent = []
        real_knock = sch.knock
        sch.knock = lambda host, port, key, bind_ip="", tries=3: sent.append((host, port)) or True
        try:
            e._sched_knock_all(force=True)
        finally:
            sch.knock = real_knock
        check(sent == [("203.0.113.5", 45555)], f"стук не отправлен: {sent}")
        secrets_ = diagnostics.secrets_of(e)
        check(key in secrets_ and sc["pw"] in secrets_ and all(x in secrets_ for x in h["sched"]["links"]),
              "секрет расписания может попасть в отчёт")
        e.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("ICMP-туннель (1.37): ссылка, настройки сервера, скрипт, только руками и не в общей проверке")
def t_icmp_tunnel():
    from pult import vps as v
    uid, pw = "11111111-2222-4333-8444-555555555555", "abcdefghijklmnop1234"
    enc = "mlkem768x25519plus.native.0rtt." + "A" * 40
    link = v.make_icmp_link("203.0.113.5", uid, pw, enc, "Мой VPS · ICMP-туннель")
    srv = links.parse_link(link)
    ss = srv.outbound["streamSettings"]
    check(srv.supported and links.is_xicmp(srv) and ss["network"] == "kcp" and ss["kcpSettings"]["mtu"] == 1300,
          f"ссылка ICMP-туннеля разобрана не так: {ss}")
    check([x["type"] for x in ss["finalmask"]["udp"]] == ["mkcp-legacy", "xicmp"] and ss["finalmask"]["udp"][0]["settings"]["value"] == pw,
          "маскировка ICMP: внутри — шифрование mKCP с паролем, снаружи — ICMP")
    cfg = v.icmp_server_config(uid, pw, decryption="mlkem768x25519plus.native.600s.KEY")
    ib = cfg["inbounds"][0]
    check(ib["listen"] == "127.0.0.1" and ib["settings"]["decryption"].startswith("mlkem") and links.is_xicmp_ss(ib["streamSettings"]),
          "служба ICMP: порт только на 127.0.0.1, VLESS с шифрованием")
    sc = v.icmp_script(uid, pw)
    check("CAP_NET_RAW" in sc and "__CONFIG__" not in sc and "icmp_echo_ignore_all" in sc and pw in sc,
          "скрипт ICMP: права на ICMP у службы, обычный ping выключается на время работы")
    for bad in (("not-uuid", pw), (uid, "short"), (uid, "bad;pass$word12345")):
        try:
            v.icmp_script(*bad)
            check(False, f"скрипт принял неверные параметры {bad}")
        except v.VpsError:
            pass
    try:
        v.make_icmp_link("1.2.3.4/evil", uid, pw, enc, "x")
        check(False, "ссылка с неверным адресом принята")
    except v.VpsError:
        pass
    check(v.parse_icmp_result(f"5301|26.11.9|{enc}") == (5301, "26.11.9", enc), "ответ скрипта ICMP не разобран")
    tmp = tempfile.mkdtemp()
    try:
        e = make_engine(tmp)
        check(e._exp_ok(srv) is False, "ICMP-туннель попал в «Авто» — должен выбираться только руками")
        e.shutdown()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@case("Zapret2 (1.36.3): адреса VPN-серверов — в каждом профиле прямо в параметрах, шаблоны не трогаются")
def t_zapret2_exclude_ips():
    from pult import dpi
    args = ["--wf-tcp-out=80,443", "--template=base", "--ipset-exclude=x.txt", "--lua-desync=fake", "--new",
            "--import=base", "--filter-tcp=443", "--lua-desync=multisplit", "--new", "--filter-udp=443",
            "--hostlist=h.txt", "--new", "--filter-tcp=80", "--dpi-desync=fake"]
    out = dpi.exclude_ips_every_profile(args, {"203.0.113.5", "2001:db8::1", "bad.host", ""})
    tok = "--ipset-exclude-ip=2001:db8::1,203.0.113.5"
    check(out.count(tok) == 2, f"исключение не в каждом профиле с обработкой: {out}")
    first = out[:out.index("--new")]
    check(tok not in first, "исключение дописано в шаблон")
    check(dpi.exclude_ips_every_profile(args, set()) == args, "без адресов параметры изменились")


@case("1.40: самый быстрый на выгрузку — два круга (12 серверов коротко, 3 лучших точно); Steam в обходе замедлений")
def t_upload_two_rounds():
    from pult import tester as tst
    tmp = tempfile.mkdtemp()
    e = None
    old = tst.speed_test_servers
    try:
        e = make_engine(tmp)
        e._closing = True
        e.startup()
        e.add_servers("\n".join(f"vless://74444444-4444-4444-8444-444444444444@s{i}.example:443?security=reality&pbk=K&sni=a.com&type=tcp#S{i}"
                                for i in range(14)))
        wait_idle(e)
        for i, s in enumerate(e.servers):
            s.result = {"ok": True, "ping_ms": 50 + i}
        pool = e.servers[:13]
        e.ranked_pool = lambda: list(pool)
        e._need_xray = lambda: None
        rounds = []
        speeds = {f"S{i}": float(i) for i in range(14)}   # чем дальше по пингу, тем быстрее выгрузка
        speeds["S11"] = 0.0                                # один не ответил

        def fake(paths, servers, on_result, seconds=7.0, upload=False, **kw):
            rounds.append((seconds, [s.name for s in servers], upload))
            for s in servers:
                up = speeds[s.name] + (0.5 if seconds > 3 and s.name == "S9" else 0.0)  # точный круг меняет порядок
                s.result = dict(s.result or {}, up_mbps=up + (2.0 if seconds > 3 and s.name == "S9" else 0.0))
        tst.speed_test_servers = fake
        got = []
        e.connect = lambda srv, *a, **kw: got.append(srv.name)
        e.set_method = lambda m: None
        name = e.upload_pick()
        check(len(rounds) == 2 and rounds[0][0] < 3 and len(rounds[0][1]) == 12 and all(r[2] for r in rounds),
              f"первый круг — короткий, 12 серверов: {[(r[0], len(r[1])) for r in rounds]}")
        check(rounds[1][0] >= 6 and rounds[1][1] == ["S10", "S9", "S8"], f"второй круг — три самых быстрых: {rounds[1]}")
        check(name == "S9" and got == ["S9"] and e.settings.get("up_best") == e.servers[9].key and e.settings.get("sort") == "upload",
              f"выбран лучший по точному замеру: {name} {got}")
        # серверов мало — один точный круг
        rounds.clear()
        pool[:] = e.servers[:3]
        e.upload_pick()
        check(len(rounds) == 1 and rounds[0][0] >= 6, f"для трёх серверов быстрый круг не нужен: {rounds}")
        # Steam в обходе замедлений: выключен по умолчанию, включается настройкой, виден окну
        check("steampowered.com" not in e.dpi_domains() and e.dpi_state()["sites"]["steam"] is False, "Steam в обходе по умолчанию")
        check(e.set_dpi({"dpi_steam": True}) and "steampowered.com" in e.dpi_domains() and "steam-chat.com" in e.dpi_domains()
              and "steamcontent.com" not in e.dpi_domains() and e.dpi_state()["sites"]["steam"] is True, "выключатель Steam")
        from pult import share
        check("dpi_steam" in share.export(e.settings)["settings"], "Steam не переносится в файл настроек")
    finally:
        tst.speed_test_servers = old
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Zapret 1.39.5: в исключениях — адреса IPv6, свои серверы и входы своего протокола")
def t_zapret_exclude_v6():
    tmp = tempfile.mkdtemp()
    e = None
    try:
        e = make_engine(tmp)
        e._closing = True
        e.startup()
        e.add_servers("vless://74444444-4444-4444-8444-444444444444@45.11.22.33:443?security=reality&pbk=K&sni=a.com&type=tcp#A\n"
                      "vless://74444444-4444-4444-8444-444444444444@[2a01:4f8:c0c:1::2]:443?security=reality&pbk=K&sni=a.com&type=tcp#A6\n"
                      "vless://74444444-4444-4444-8444-444444444444@192.168.1.5:443?security=reality&pbk=K&sni=a.com&type=tcp#Home")
        wait_idle(e)
        e.settings["vps_hosts"] = [{"id": "x", "host": "45.11.22.34", "ip6": "2a01:4f8::9", "name": "Мой"}, "мусор"]
        by = {x.name: x for x in e.servers}
        e.current = by["A6"]   # подключены к запасному входу по IPv6
        ips = e._vpn_server_ips()
        check({"2a01:4f8:c0c:1::2", "45.11.22.34", "2a01:4f8::9"} <= ips, f"не все адреса в исключениях: {sorted(ips)}")
        e.current = by["Home"]
        check("192.168.1.5" not in e._vpn_server_ips(), "домашний адрес попал в исключения zapret")
        e.current = by["A"]
        ips = e._vpn_server_ips()
        check("45.11.22.33" in ips, f"адрес текущего сервера не в исключениях: {sorted(ips)}")
        out = dpi.exclude_ips_every_profile(["--filter-tcp=443", "--lua-desync=fake"], ips)
        check(any(a.startswith("--ipset-exclude-ip=") and "2a01:4f8::9" in a and "45.11.22.33" in a for a in out),
              f"адреса не дошли до параметров zapret2: {out}")
        e.current = None
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Падение движка TUN (1.36.3): одна запись, а не каждую секунду, пока занята другая задача")
def t_tun_death_once():
    tmp = tempfile.mkdtemp()
    e = None
    try:
        e = make_engine(tmp)
        e._closing = True
        e.startup()
        e.add_servers("vless://74444444-4444-4444-8444-444444444444@fast.example:443?security=reality&pbk=K&sni=a.com&type=tcp#Q")
        wait_idle(e)
        e.connect(e.servers[0])
        check(e.connected, "подключение")

        class DeadTun:
            alive_now = False

            def alive(self):
                return self.alive_now

            def death_note(self):
                return "tun2proxy_bin] Main function exiting normally."

            def stop(self):
                pass
        dead = DeadTun()
        real_tun, real_busy, real_log = e.tun_proc, e.is_busy, e.log
        lines: list = []
        e.tun_proc, e.tun_active = dead, "tun2proxy"
        e.is_busy = lambda: True  # идёт автонастройка — переподключиться сейчас нельзя
        e.log = lambda text, *a, **kw: lines.append(text)
        try:
            for tick in range(1, 31):
                e._monitor_tick(tick * 7 + 1)
            died = [x for x in lines if "неожиданно остановился" in x]
            check(len(died) == 1, f"за 30 с записей о падении: {len(died)}")
            check(sum("падает снова и снова" in x for x in lines) == 0, "одно падение посчитано как много")
            dead.alive_now = True  # переподключились — движок снова работает
            e._monitor_tick(500)
            dead.alive_now = False  # и упал ещё раз — это новое падение, оно записывается
            e._monitor_tick(501)
            check(sum("неожиданно остановился" in x for x in lines) == 2, "новое падение не записано")
        finally:
            e.tun_proc, e.is_busy, e.log, e.tun_active = real_tun, real_busy, real_log, ""
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Ядро Xray 1.39.4: сверка контрольной суммы скачанного архива")
def t_xray_sum():
    import hashlib
    with tempfile.TemporaryDirectory() as tmp:
        z = os.path.join(tmp, "x.zip")
        with open(z, "wb") as f:
            f.write(b"core")
        good = hashlib.sha256(b"core").hexdigest()
        dgst = f"MD5= 00\nSHA1= 11\nSHA2-256= {good}\nSHA2-512= {'a' * 128}\n"
        check(xray.parse_dgst(dgst) == good and xray.parse_dgst("SHA256= " + good.upper()) == good
              and xray.parse_dgst("SHA2-512= " + "a" * 128) == "" and xray.parse_dgst("") == "", "разбор файла .dgst")
        check(all(re.fullmatch(r"[0-9a-f]{64}", v) for v in xray.LEGACY_SHA256.values())
              and "Xray-windows-64.zip" in xray.LEGACY_SHA256, "вписанные суммы совместимого ядра")
        old = netutil.http_get
        calls = []
        try:
            def fake(url, **kw):
                calls.append(url)
                return fake.answer
            netutil.http_get = fake
            fake.answer = (200, {}, dgst.encode())
            xray.verify_zip(z, "https://example.invalid/x.zip")
            check(calls == ["https://example.invalid/x.zip.dgst"] and os.path.isfile(z), "верная сумма не принята")
            fake.answer = (404, {}, b"")
            xray.verify_zip(z, "https://example.invalid/x.zip")   # сверить не с чем — как раньше
            check(os.path.isfile(z), "без файла .dgst архив должен остаться")
            fake.answer = (200, {}, dgst.replace(good, "0" * 64).encode())
            try:
                xray.verify_zip(z, "https://example.invalid/x.zip")
                check(False, "архив с чужой суммой принят")
            except xray.XrayError as exc:
                check("контрольной суммой" in str(exc) and not os.path.exists(z), "чужой архив не удалён")
            with open(z, "wb") as f:
                f.write(b"core")
            calls.clear()
            try:
                xray.verify_zip(z, "https://example.invalid/x.zip", want="1" * 64)
                check(False, "совместимое ядро с чужой суммой принято")
            except xray.XrayError:
                check(calls == [], "вписанная сумма не должна ходить в сеть")
            with open(z, "wb") as f:
                f.write(b"core")
            xray.verify_zip(z, "https://example.invalid/x.zip", want=good)
        finally:
            netutil.http_get = old


@case("Помощник администратора 1.39.4: zapret не пишет файлы, файлы только свои, ядро — с проверенной копии конфига")
def t_helper_strict():
    from pult import admin_helper as ah
    with tempfile.TemporaryDirectory() as tmp:
        bin_dir = os.path.join(tmp, "app", "bin")
        zap = os.path.join(bin_dir, "zapret")
        data = os.path.join(tmp, "app", "data")
        for rel in ("xray.exe", "zapret/bin/winws.exe", "zapret/bin/winws2.exe", "zapret/lists/list-general.txt",
                    "zapret/bin/quic_initial.bin", "zapret/general.bat"):
            path = os.path.join(bin_dir, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write('--lua-desync=luaexec:code="desync.rnd=brandom(8)" ^\n' if rel.endswith(".bat") else rel)
        os.makedirs(data)
        allowed = {"xray": os.path.join(bin_dir, "xray.exe"), "winws": os.path.join(zap, "bin", "winws.exe"),
                   "winws2": os.path.join(zap, "bin", "winws2.exe")}
        h = ah.Helper("t", allowed, 0, data)
        cwd = os.path.join(zap, "bin")
        lists = os.path.join(zap, "lists", "list-general.txt")
        good = ["--wf-tcp=80,443", "--wf-udp=443,50000-50100", "--filter-tcp=443", "--hostlist=" + lists,
                "--ipset-exclude=" + os.path.join(zap, "lists", "ipset-exclude.txt"), "--dpi-desync=fake,multisplit",
                "--dpi-desync-fake-quic=" + os.path.join(zap, "bin", "quic_initial.bin"), "--dpi-desync-fake-tls=0x1603",
                "--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com", "--new", "--wf-iface=12",
                "--hostlist-auto-fail-threshold=3", "--dpi-desync-split-seqovl-pattern=quic_initial.bin",
                "--ipset=" + os.path.join(data, "dpi", "own.txt")]
        check(h._check_args("winws", good, cwd) == "", f"обычные параметры zapret не приняты: {h._check_args('winws', good, cwd)}")
        outside = os.path.join(tmp, "elsewhere", "x.txt")
        for bad, what in (
                ("--debug=@" + os.path.join(data, "d.log"), "журнал в файл"),
                ("--DEBUG=1", "журнал (другой регистр)"),
                ("--wf-save=" + outside, "сохранение фильтра в файл"),
                ("--hostlist-auto=" + lists, "автосписок (запись в файл)"),
                ("--hostlist-auto-debug=" + outside, "журнал автосписка"),
                ("--writeable=" + outside, "папка для записи из lua"),
                ("@" + os.path.join(data, "opts.txt"), "файл с параметрами"),
                ("$" + os.path.join(data, "opts.txt"), "файл с параметрами ($)"),
                ("--hostlist=" + outside, "список вне программы"),
                ("--wf-raw=@" + outside, "фильтр из файла вне программы"),
                ("--blob=x:@" + outside, "файл-обманка вне программы"),
                ("--hostlist=" + os.path.join("..", "..", "..", "..", "elsewhere", "x.txt"), "путь с «..»"),
                ("--dpi-desync-fake-tls=C:\\Windows\\win.ini", "файл Windows"),
        ):
            for kind in ("winws", "winws2"):
                check(h._check_args(kind, ["--wf-tcp=443", bad], cwd) != "", f"{kind}: принят параметр — {what}")
        check(ah.winws_path("--blob=quic:+5@C:\\z\\f.bin") == "C:\\z\\f.bin" and ah.winws_path("--wf-tcp=80,443") == ""
              and ah.winws_path("--filter-l7=discord,stun") == "" and ah.winws_flag("--WF-Save=x") == "--wf-save",
              "разбор параметров zapret")
        # код lua прямо в параметре: при запуске без окна Windows — только тот, что есть в сборке
        dst = os.path.join(tmp, "pf", "VEDOMYJ", "Helper", "bin", "zapret")
        os.makedirs(os.path.join(dst, "bin"))
        with open(os.path.join(dst, "general.bat"), "w", encoding="utf-8") as f:
            f.write('--lua-desync=luaexec:code="desync.rnd=brandom(8)" ^\n')
        ht = ah.Helper("t", {"winws2": os.path.join(dst, "bin", "winws2.exe")}, 0, data, src={"winws2": allowed["winws2"]})
        check(ht._check_args("winws2", ["--lua-desync=luaexec:code=desync.rnd=brandom(8)"], cwd) == "",
              "код lua из сборки (без кавычек после разбора .bat) не принят")
        check(ht._check_args("winws2", ["--lua-desync=fake:blob=fake_default_tls:repeats=6"], cwd) == "", "обычная стратегия lua не принята")
        check(ht._check_args("winws2", ["--lua-desync=luaexec:code=io.open('C:/x','w')"], cwd) != "", "чужой код lua принят без окна Windows")
        check(ht._check_args("winws2", ["--hostlist=" + lists], cwd) == "", "списки сборки (лежат у программы) не приняты в режиме задачи")
        # конфиг ядра: проверяется и запускается одна и та же копия в папке администратора
        run = os.path.join(tmp, "pf", "VEDOMYJ", "Run")
        h.run_dir, h.secure_dir = (lambda: run), (lambda folder: os.makedirs(folder, exist_ok=True) or True)
        cfg = os.path.join(data, "run.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"log": {"error": os.path.join(data, "e.log")}, "inbounds": []}, f)
        args, err = h._freeze_config("main", "xray", ["run", "-c", cfg])
        check(err == "" and ah._inside(args[2], run) and args[2].endswith(".json")
              and open(args[2], encoding="utf-8").read() == open(cfg, encoding="utf-8").read(), f"копия конфига: {err} {args}")
        with open(cfg, "w", encoding="utf-8") as f:   # подмена после проверки — ядро её уже не увидит
            json.dump({"log": {"error": os.path.join(tmp, "elsewhere", "pwn.log")}}, f)
        check("e.log" in open(args[2], encoding="utf-8").read(), "копия изменилась вслед за исходным файлом")
        check(h._check_args("xray", args, "", args[2]) == "" and h._check_args("xray", args) != "",
              "копия принимается только как только что проверенная")
        check("журнал" in h._freeze_config("main", "xray", ["run", "-c", cfg])[1], "конфиг с журналом вне программы принят")
        check(h._freeze_config("main", "xray", ["run", "-c", os.path.join(tmp, "elsewhere.json")])[1] != ""
              and h._freeze_config("main", "xray", ["run", "-config", cfg])[1] != "", "чужой конфиг или параметры приняты")
        with open(cfg, "w", encoding="utf-8") as f:
            f.write("[1, 2]")
        check(h._freeze_config("main", "xray", ["run", "-c", cfg])[1] != "", "конфиг-не-словарь принят")
        # копия убирается при остановке; остатки — при запуске помощника
        h.frozen["main"] = args[2]
        h.stop("main")
        check(not os.path.exists(args[2]), "копия конфига осталась после остановки")
        with open(os.path.join(run, "old-xray-1-2.json"), "w") as f:
            f.write("{}")
        ah.clean_run_dir(run)
        check(os.listdir(run) == [], "остатки копий не убраны")
        # нет папки администратора (не Windows, нет прав) — как раньше, с исходного файла
        h.secure_dir = lambda folder: False
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"inbounds": []}, f)
        args, err = h._freeze_config("main", "xray", ["run", "-c", cfg])
        check(err == "" and args[2] == cfg, "без папки администратора ядро должно запускаться с исходного файла")


@case("Разрешение Windows один раз (1.36.3): копия помощника, задача Планировщика, проверки")
def t_admin_task():
    from pult import admin_helper as ah, elevated
    with tempfile.TemporaryDirectory() as tmp:
        bin_dir = os.path.join(tmp, "app", "bin")
        zap = os.path.join(bin_dir, "zapret")
        for rel in ("xray.exe", "geoip.dat", "sing-box.exe", "wintun.dll", "zapret/bin/winws2.exe",
                    "zapret/bin/cygwin1.dll", "zapret/lua/zapret-lib.lua", "zapret/lists/list-general.txt"):
            path = os.path.join(bin_dir, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(rel)
        allowed = {"xray": os.path.join(bin_dir, "xray.exe"), "singbox": os.path.join(bin_dir, "sing-box.exe"),
                   "winws2": os.path.join(zap, "bin", "winws2.exe"), "tun2proxy": os.path.join(bin_dir, "nope.exe")}
        files = {k.replace(os.sep, "/") for k in ah.trust_files(allowed)}
        check({"xray.exe", "sing-box.exe", "wintun.dll", "zapret/bin/winws2.exe", "zapret/bin/cygwin1.dll",
               "zapret/lua/zapret-lib.lua"} <= files, f"копируются не те файлы: {sorted(files)}")
        check(not any("lists/" in f or f.endswith(".dat") for f in files), "списки zapret и geo-файлы — данные, не копируются")
        k1 = ah.trust_fingerprint(ah.trust_files(allowed))
        with open(os.path.join(zap, "lua", "zapret-lib.lua"), "w") as f:
            f.write("changed")
        check(ah.trust_fingerprint(ah.trust_files(allowed)) != k1, "изменился скрипт lua — отпечаток копии тот же")
        # lua в zapret2: только файл из сборки, не строка кода
        h = ah.Helper("t", allowed, 0, tmp)
        check(h._check_args("winws2", ["--lua-init=fake_default_tls = tls_mod(fake_default_tls,'rnd')"]) == "",
              "строка кода lua из сборки не принята при обычном запуске")
        check(h._check_args("winws2", ["--lua-init=@" + os.path.join(zap, "lua", "zapret-lib.lua")]) == "", "файл lua сборки не принят")
        check(h._check_args("winws2", ["--lua-init=@" + os.path.join(tmp, "evil.lua")]) != "", "lua вне сборки принят")
        # режим задачи: программы — из копии, пути lua переписываются на копию, чужой exe не принимается
        dst = os.path.join(tmp, "pf", "VEDOMYJ", "Helper")
        copy = {"winws2": os.path.join(dst, "bin", "zapret", "bin", "winws2.exe"), "xray": os.path.join(dst, "bin", "xray.exe")}
        ht = ah.Helper("t", copy, 0, tmp, src={"winws2": allowed["winws2"], "xray": allowed["xray"]})
        args = ht._remap("winws2", ["--lua-init=@" + os.path.join(zap, "lua", "zapret-lib.lua"), "--hostlist=" + os.path.join(zap, "lists", "x.txt")])
        check(os.path.normcase(args[0]) == os.path.normcase("--lua-init=@" + os.path.join(dst, "bin", "zapret", "lua", "zapret-lib.lua"))
              and args[1].startswith("--hostlist=" + zap),
              f"пути lua не переписаны на копию: {args}")
        check(ht._check_args("winws2", args) == "", "переписанный путь lua не принят")
        os.makedirs(os.path.join(dst, "bin", "zapret"), exist_ok=True)
        with open(os.path.join(dst, "bin", "zapret", "general.bat"), "w", encoding="utf-8") as f:
            f.write('--lua-init="fake_default_tls = tls_mod(fake_default_tls,\'rnd\')" ^\n')
        check(ht._check_args("winws2", ["--lua-init=fake_default_tls = tls_mod(fake_default_tls,'rnd')"]) == "",
              "строка кода lua из сборки не принята в режиме задачи")
        check(ht._check_args("winws2", ["--lua-init=os.execute('calc')"]) != "", "чужая строка кода lua принята в режиме задачи")
        check("запрещ" in ht.start("x", "xray", os.path.join(tmp, "other.exe"), [], "").get("error", ""), "чужой exe принят")
        check("только из обычного" in ht._trust_install().get("error", ""), "копию обновил помощник из самой задачи")
        # 1.38.2: аудит — в режиме задачи только DNS «автоматически»; ядро не читает файлы вне программы; чужая папка
        check("обычного запуска" in ht._check_run("dns", ["static", "12", "203.0.113.5"]), "чужой DNS без окна Windows")
        check(ht._check_run("dns", ["dhcp", "12"]) == "", "DNS «автоматически» в режиме задачи не принят")
        check(h._check_run("dns", ["static", "12", "203.0.113.5"]) == "", "прежний DNS при обычном запуске не принят")
        cfgdir = os.path.join(tmp, "cfgs")
        os.makedirs(cfgdir, exist_ok=True)
        hc = ah.Helper("t", allowed, 0, cfgdir)
        for kind, cfg, good in (
                ("xray", {"routing": {"rules": [{"domain": ["geosite:ru", "ext:geosite.dat:ru"]}]}}, True),
                ("xray", {"routing": {"rules": [{"ip": ["ext:..\\..\\Windows\\system32\\config\\SAM:x"]}]}}, False),
                ("xray", {"routing": {"rules": [{"domain": ["ext:C:/secret.dat:x"]}]}}, False),
                ("singbox", {"route": {"rule_set": [{"type": "local", "tag": "a", "path": os.path.join(cfgdir, "a.srs")}]}}, True),
                ("singbox", {"route": {"rule_set": [{"type": "local", "tag": "a", "path": "C:\\Users\\x\\secret"}]}}, False),
                ("singbox", {"outbounds": [{"type": "vless", "transport": {"type": "ws", "path": "/ws"}}]}, True),
                ("singbox", {"inbounds": [{"type": "x", "tls": {"key_path": "C:\\other\\key.pem"}}]}, False)):
            path = os.path.join(cfgdir, "c.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            err = hc._check_config(path, kind)
            check((err == "") == good, f"конфиг {kind} {json.dumps(cfg)[:80]}: {err or 'принят'}")
        check("рабочая папка" in h.start("x", "xray", allowed["xray"], ["run", "-c", os.path.join(tmp, "c.json")],
                                          os.path.join(tmp, "elsewhere")).get("error", "")
              or "конфиг" in h.start("x", "xray", allowed["xray"], ["run", "-c", os.path.join(tmp, "c.json")],
                                     os.path.join(tmp, "elsewhere")).get("error", ""), "запуск из чужой папки")
        # задача: с наивысшими правами, без пароля, обычный приоритет, пути в кавычках
        xml = ah.task_xml("S-1-5-21-1-2-3-1001", r"C:\Program Files\VEDOMYJ\Helper\python\pythonw.exe",
                          r"C:\Program Files\VEDOMYJ\Helper\admin_helper.py", r"C:\Program Files\VEDOMYJ\Helper\manifest.json")
        check("<RunLevel>HighestAvailable</RunLevel>" in xml and "<LogonType>InteractiveToken</LogonType>" in xml
              and "<Priority>4</Priority>" in xml and "<Password>" not in xml and "&quot;" not in xml
              and '-I -B "C:\\Program Files\\VEDOMYJ\\Helper\\admin_helper.py" --task' in xml, "задача Планировщика собрана неверно")
        # Python: обычный — без site-packages, тестов и .pyc; встроенный — целиком
        py = os.path.join(tmp, "py")
        for rel in ("python.exe", "pythonw.exe", "python313.dll", "NEWS.txt", "DLLs/_socket.pyd", "Lib/os.py",
                    "Lib/site-packages/evil.py", "Lib/test/t.py", "Lib/__pycache__/os.cpython-313.pyc", "Scripts/pip.exe"):
            path = os.path.join(py, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").close()
        got = {k.replace(os.sep, "/") for k in ah.python_files(py)}
        check(got == {"python.exe", "pythonw.exe", "python313.dll", "DLLs/_socket.pyd", "Lib/os.py"}, f"Python копируется не так: {sorted(got)}")
        # запуск задачей: ключ и процесс — из файла-просьбы (он удаляется), остальное — из описания копии
        data = os.path.join(tmp, "data")
        os.makedirs(data)
        os.makedirs(dst, exist_ok=True)
        real_dir, real_file = ah.trust_dir, ah.__file__
        ah.trust_dir = lambda: dst
        ah.__file__ = os.path.join(dst, "admin_helper.py")
        try:
            man = os.path.join(dst, ah.TRUST_MANIFEST)
            req = os.path.join(data, ah.REQUEST_FILE)

            def setup(allowed_map, token, parent=os.getpid()):
                with open(man, "w", encoding="utf-8") as f:
                    json.dump({"data": data, "allowed": allowed_map, "src": {"xray": allowed["xray"]}}, f)
                with open(req, "w", encoding="utf-8") as f:
                    json.dump({"token": token, "parent": parent}, f)
            setup(copy, "a" * 32)
            ht = ah.task_helper(man)
            check(ht is not None and ht.token == "a" * 32 and ht.data_dir == data and ht.src.get("xray"), "задача не приняла просьбу программы")
            check(not os.path.exists(req), "файл-просьба не удалён")
            setup(copy, "not-a-token")
            check(ah.task_helper(man) is None, "принят неверный ключ")
            setup({"xray": os.path.join(tmp, "evil.exe")}, "b" * 32)
            check(ah.task_helper(man) is None, "программа вне копии принята")
            setup(copy, "c" * 32)
            check(ah.task_helper(os.path.join(tmp, "manifest.json")) is None, "принято описание не из папки копии")
            check(ah.read_manifest().get("data") == data, "описание копии не читается")
        finally:
            ah.trust_dir, ah.__file__ = real_dir, real_file
        # программа: выключено (или не Windows) — обычный запуск с окном
        a = elevated.AdminHelper(tmp, data, allowed, use_task=lambda: True)
        check(a.task_state() == ("off" if not elevated.IS_WINDOWS else a.task_state()), "состояние задачи не «выкл» вне Windows")
        key = a.trust_key()
        check(key and key == a.trust_key(), "отпечаток копии непостоянен")


@case("Код: ответы программ читаются с явной кодировкой (русская Windows не ломает чтение)")
def t_subprocess_encoding():
    # 1.35.2: text=True без encoding → Windows читает ответ как cp1251; в ответе tasklist/sc/PowerShell (cp866)
    # байт 0x98 («Ш») роняет поток чтения, и .stdout становится None («NoneType has no attribute splitlines»).
    import glob
    files = [f for f in sorted(glob.glob(os.path.join(APP_DIR, "pult", "*.py"))) if not f.endswith("selftest.py")] + [
        os.path.join(APP_DIR, n) for n in ("main.py", "check.py", "field_check.py", "update_from_zip.py",
                                            "full_check.py", "live_check.py")
        if os.path.isfile(os.path.join(APP_DIR, n))]
    bad = []
    for path in files:
        tree = ast.parse(open(path, encoding="utf-8").read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            text = kw.get("text") or kw.get("universal_newlines")
            if isinstance(text, ast.Constant) and text.value is True and ("encoding" not in kw or "errors" not in kw):
                bad.append(f"{os.path.relpath(path, APP_DIR)}:{node.lineno}")
    check(not bad, "text=True без encoding= и errors=: " + ", ".join(bad))
    # и сама ловушка: ответ в cp866 с буквой «Ш» читается, а не превращается в None
    if os.name != "nt":
        r = subprocess.run([sys.executable, "-c", "import sys; sys.stdout.buffer.write('Ш служба'.encode('cp866'))"],
                           capture_output=True, text=True, encoding="cp866", errors="replace", timeout=20)
        check(r.stdout == "Ш служба", f"ответ в cp866 прочитан неверно: {r.stdout!r}")


@case("Код: нет необъявленных имён (ошибки вида «name … is not defined»)")
def t_names():
    import builtins
    import glob
    import symtable
    files = sorted(glob.glob(os.path.join(APP_DIR, "pult", "*.py"))) + [
        os.path.join(APP_DIR, n) for n in ("main.py", "check.py", "field_check.py", "update_from_zip.py", "full_check.py")
        if os.path.isfile(os.path.join(APP_DIR, n))]
    bad = []
    for path in files:
        src = open(path, encoding="utf-8").read()
        tree = ast.parse(src)
        top = symtable.symtable(src, path, "exec")
        known = {x.get_name() for x in top.get_symbols() if x.is_assigned() or x.is_imported() or x.is_namespace()}
        known |= {n for node in ast.walk(tree) if isinstance(node, ast.Global) for n in node.names}
        known |= {"__file__", "__name__", "__doc__", "__spec__"}

        def walk(tab, where):
            for sym in tab.get_symbols():
                n = sym.get_name()
                if sym.is_referenced() and sym.is_global() and not sym.is_declared_global() \
                        and n not in known and not hasattr(builtins, n):
                    bad.append(f"{os.path.basename(path)}: {where}/{tab.get_name()} → {n}")
            for ch in tab.get_children():
                walk(ch, f"{where}/{tab.get_name()}" if tab.get_name() != "top" else "")
        walk(top, "")
    check(not bad, "необъявленные имена: " + "; ".join(bad[:10]))


@case("Перевод: все сообщения программы переводятся на английский")
def t_i18n():
    i18n.set_lang("en")
    try:
        skip = ("Мой VPN", "Fast", "Slow", "Dead", "Hy2", "Дом", "Мой AWG", "Мой сервер", "Включите отправку HWID",
                "Подписка истекла", "Госуслуги", "Обычный", "Резидент", "Мама — компьютер", "Мама — телефон", "Папа — телефон",
                "Сын", "Новая", "Мамин", "Яндекс", "Сбербанк", "Т-Банк")  # имена сервисов — как есть
        bad = []
        for msg in dict.fromkeys(MESSAGES):
            text = msg[9:] if len(msg) > 9 and msg[2] == ":" and msg[5] == ":" else msg
            if i18n.untranslated(text, keep=skip):
                bad.append(text)
        check(not bad, "без перевода: " + " | ".join(bad[:8]))
    finally:
        i18n.set_lang("ru")


@case("Перевод: все фразы в коде программы имеют английский вариант")
def t_i18n_static():
    import ast
    import glob
    import re
    cyr = re.compile("[А-Яа-яЁё]")
    # служебные слова (поиск по тексту, внутренние статусы, названия сервисов) показывать не нужно
    skip_funcs = {"problem_report", "_busy_kind", "_kind_of", "status_code", "human_bytes", "describe", "_collect_report",
                  "_hours_text"}
    skip_strings = set(links.STUB_WORDS) | {s["name"] for s in services.SERVICES} | {
        "Enigma", "работает", "не отвечает", "не поддерживается", "сообщение провайдера", "ошибка настроек",
        "ошибка ядра", "медленно/обрыв", "проверяю…", "замер скорости…", "перестал отвечать", "<ссылка на подписку>",
        "Провайдер:", "Загрузки", "Отчёты", "Полная проверка.bat", "уже существует", "подпись", engmod.Engine.WL_NAME.pattern, *__import__("pult.netprofile", fromlist=["x"]).PATTERNS,
        *subscription.BLOCK_PAGE_MARKS, "страницу блокировки", *xray.VIRUS_WORDS,
        __import__("pult.collect", fromlist=["x"])._IMPORTANT.pattern}
    i18n.set_lang("en")
    bad = []
    try:
        for path in sorted(glob.glob(os.path.join(APP_DIR, "pult", "*.py"))):
            if os.path.basename(path) in ("countries.py", "i18n.py", "selftest.py", "diagnostics.py", "fullcheck.py",
                                          "errorlog.py", "apply_update.py",  # apply_update: отчёт об обновлении — файл на русском
                                          "codes.py",  # 1.38.2: codes — тексты FAQ для канала (в окне показывается только код)
                                          "debugchain.py"):  # 1.39: тексты сразу на двух языках (L)
                continue
            tree = ast.parse(open(path, encoding="utf-8").read())
            ignore = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.Module)) and node.body and \
                        isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                    ignore.add(id(node.body[0].value))  # строки документации
                if isinstance(node, ast.FunctionDef) and node.name in skip_funcs:
                    ignore.update(id(n) for n in ast.walk(node))
                if isinstance(node, ast.JoinedStr):
                    ignore.update(id(v) for v in node.values)
            for node in ast.walk(tree):
                if id(node) in ignore:
                    continue
                if isinstance(node, ast.JoinedStr):
                    text = "".join(str(v.value) if isinstance(v, ast.Constant) else "7" for v in node.values)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    text = node.value
                else:
                    continue
                if cyr.search(text) and text not in skip_strings and i18n.untranslated(text):
                    bad.append(f"{os.path.basename(path)}:{node.lineno}: {text[:60]}")
    finally:
        i18n.set_lang("ru")
    check(not bad, f"без перевода ({len(bad)}): " + " | ".join(bad[:60]))


# ---------- тесты: движки (Hysteria2, мост sing-box, AmneziaWG) ----------

AWG_CONF = """[Interface]
PrivateKey = cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MTI=
Address = 10.8.1.7/32
DNS = 1.1.1.1
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 33
H1 = 1844
H2 = 2981
H3 = 3110
H4 = 4129

[Peer]
PublicKey = cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHViMTI=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = awg.example:51820
PersistentKeepalive = 25
"""


def _amnezia_key(obj: dict) -> str:
    """Ключ AmneziaVPN vpn://: base64url(4 байта длины + zlib(JSON)) — как его делает приложение Amnezia."""
    import struct
    import zlib
    raw = json.dumps(obj).encode()
    return "vpn://" + base64.urlsafe_b64encode(struct.pack(">I", len(raw)) + zlib.compress(raw)).decode().rstrip("=")


@case("Движки: ссылки Hysteria2, TUIC, AnyTLS, конфиг и ключ AmneziaWG, секреты не попадают в отчёт")
def t_engine_links():
    from pult import diagnostics
    s = links.parse_link("hysteria2://p%40ss@h2.example:8443/?sni=s.example&obfs=salamander&obfs-password=op#H2")
    ob = s.outbound
    ss = ob["streamSettings"]
    check(s.supported and ob["protocol"] == "hysteria" and ob["settings"] == {"version": 2, "address": "h2.example", "port": 8443},
          f"Hysteria2 → Xray: {ob}")
    check(ss["network"] == "hysteria" and ss["hysteriaSettings"] == {"version": 2, "auth": "p@ss"}, f"пароль: {ss}")
    check(ss["tlsSettings"]["serverName"] == "s.example" and ss["tlsSettings"]["alpn"] == ["h3"], f"TLS: {ss['tlsSettings']}")
    check(ss["finalmask"]["udp"][0] == {"type": "salamander", "settings": {"password": "op"}}, "маскировка Salamander")
    check(links.kind_of(s) == "hy2" and xray.fingerprint_of(ob) is None and s.engine == "xray", "движок hy2, отпечатка TLS у QUIC нет")
    # «не проверять сертификат»: новые ядра Xray так не умеют (с 1.06.2026 allowInsecure — ошибка настроек)
    hi = links.parse_link("hysteria2://p%40ss@h2.example:8443/?sni=s.example&obfs=salamander&obfs-password=op&insecure=1#H2i")
    check(hi.engine == "singbox" and hi.tls_unverified and links.kind_of(hi) == "hy2"
          and hi.sb_outbound == {"type": "hysteria2", "server": "h2.example", "server_port": 8443, "password": "p@ss",
                                 "tls": {"enabled": True, "server_name": "s.example", "insecure": True, "alpn": ["h3"]},
                                 "obfs": {"type": "salamander", "password": "op"}},
          f"Hysteria2 с самоподписанным сертификатом — через мост sing-box: {hi.sb_outbound}")
    hp = links.parse_link("hy2://pw@h5.example:443?insecure=1&pinSHA256=" + "ab" * 32 + "#pinned")
    check(hp.engine == "xray" and not hp.tls_unverified
          and "allowInsecure" not in hp.outbound["streamSettings"]["tlsSettings"], "с отпечатком — прямо в Xray")
    v = links.parse_link("vless://71111111-1111-4111-8111-111111111111@self.example:443?type=ws&security=tls&sni=s.example"
                         "&allowInsecure=1#Self")
    check(v.tls_unverified and "allowInsecure" not in json.dumps(v.outbound), "allowInsecure убран из настроек ядра")
    from pult import certpin
    pins: dict = {}
    check(certpin.fill([v, s], pins) == 1 and len(pins[v.key]) == 64, f"отпечаток снят только у нужного: {pins}")
    old = dict(xray.CERT_PINS)
    try:
        xray.CERT_PINS.clear()
        xray.CERT_PINS.update(pins)
        tls = xray.tagged_outbounds(v, "proxy")[0]["streamSettings"]["tlsSettings"]
        check(tls.get("pinnedPeerCertSha256") == pins[v.key] and "allowInsecure" not in tls, f"в ядро — отпечаток: {tls}")
    finally:
        xray.CERT_PINS.clear()
        xray.CERT_PINS.update(old)
    cfg = links.servers_from_json({"outbounds": [{"protocol": "trojan", "settings": {"servers": [
        {"address": "j.example", "port": 443, "password": "p"}]}, "streamSettings": {"security": "tls", "tlsSettings": {
            "serverName": "j.example", "allowInsecure": True}}}]})
    check(cfg[0].tls_unverified and "allowInsecure" not in json.dumps(cfg[0].outbound), "и в JSON-подписках")
    # одна и та же точка выхода под разными названиями (JSON-подписки) — разные серверы, а не «подключён» у всех
    same = {"protocol": "vless", "settings": {"vnext": [{"address": "n.example", "port": 443, "users": [{"id": "x"}]}]},
            "streamSettings": {"security": "reality", "realitySettings": {"publicKey": "K", "serverName": "a.com"}}}
    two = links.servers_from_json([{"remarks": "Германия", "outbounds": [same]}, {"remarks": "Германия 2", "outbounds": [same]}])
    check(len(two) == 2 and two[0].key != two[1].key, "разные записи с одним outbound — разные ключи")
    s2 = links.parse_link("hy2://secret@h3.example#Short")
    check(s2.port == 443 and s2.name == "Short", "hy2:// без порта — 443")
    check(not links.parse_link("hy2://x@h.example:443?obfs=gfw#z").supported, "неизвестная маскировка — не поддерживается")
    check(not links.parse_link("hysteria://x@h.example:443#v1").supported, "Hysteria первой версии — нет")
    w = links.parse_link("wireguard://key@wg.example:51820#WG")
    check(not w.supported and "AmneziaWG" in w.note, f"обычный WireGuard: {w.note}")
    t = links.parse_link("tuic://3f1a0000-0000-4000-8000-000000000001:pw@t.example:443?sni=t.example&alpn=h3"
                         "&congestion_control=cubic#T")
    check(t.engine == "singbox" and links.kind_of(t) == "singbox", "TUIC — через мост sing-box")
    check(t.sb_outbound["type"] == "tuic" and t.sb_outbound["uuid"].startswith("3f1a") and t.sb_outbound["password"] == "pw"
          and t.sb_outbound["congestion_control"] == "cubic" and t.sb_outbound["tls"]["server_name"] == "t.example",
          f"TUIC: {t.sb_outbound}")
    a = links.parse_link("anytls://pw2@a.example:443?sni=a.example#A")
    check(a.engine == "singbox" and a.sb_outbound["type"] == "anytls" and a.sb_outbound["password"] == "pw2", "AnyTLS")
    # AmneziaWG: текст конфига целиком → одна строка awg://, обратно — тот же конфиг
    lst = links.text_to_links("# Мой AWG\n" + AWG_CONF)
    check(len(lst) == 1 and lst[0].startswith("awg://"), f"конфиг → awg://: {lst}")
    g = links.parse_link(lst[0])
    check(g.engine == "awg" and g.name == "Мой AWG" and g.address == "awg.example" and g.port == 51820, f"AWG: {g.name} {g.endpoint}")
    check("PrivateKey" in g.awg_conf and not g.note, "конфиг сохранён, маскировка есть")
    plain = links.parse_link(links.awg_link(AWG_CONF.replace("Jc = 4\n", "").replace("S1 = 15\n", "").replace("S2 = 33\n", "")
                                            .replace("H1 = 1844\nH2 = 2981\nH3 = 3110\nH4 = 4129\n", "")
                                            .replace("Jmin = 40\nJmax = 70\n", ""), "plain"))
    check("WireGuard" in plain.note, f"без маскировки — предупреждение: {plain.note}")
    try:
        links.text_to_links("[Interface]\nAddress = 1.2.3.4\n[Peer]\nAllowedIPs = 0.0.0.0/0")
        check(False, "конфиг без ключей принят")
    except links.LinkError:
        pass
    # ключ Amnezia vpn://: внутри AmneziaWG и Xray
    vless_ob = links.parse_link("vless://61111111-1111-4111-8111-111111111111@x.example:443?security=reality&pbk=K"
                                "&sni=a.com&type=tcp#X").outbound
    key = _amnezia_key({"description": "Мой сервер", "containers": [
        {"container": "amnezia-awg", "awg": {"last_config": json.dumps({"config": AWG_CONF})}},
        {"container": "amnezia-xray", "xray": {"last_config": json.dumps({"outbounds": [vless_ob]})}}]})
    got = links.text_to_links(key)
    check(len(got) == 2 and got[0].startswith("awg://") and got[1].startswith("xrayjson://"), f"ключ vpn:// → {got}")
    names = [links.parse_link(x).name for x in got]
    check(names[0] == "Мой сервер" and links.parse_link(got[1]).address == "x.example", f"имена и адрес: {names}")
    try:
        links.text_to_links(_amnezia_key({"containers": [{"container": "amnezia-openvpn"}]}))
        check(False, "пустой ключ принят")
    except links.LinkError as exc:
        check("ни AmneziaWG, ни Xray" in str(exc), str(exc))
    # секреты: ссылки и ключи не попадают в отчёт
    e = type("E", (), {})()
    e.settings = {}
    e.servers = [g, t, s]
    sec = diagnostics.secrets_of(e)
    text = (f"конфиг {g.awg_conf} ссылка {g.link} ключ {key} tuic {t.sb_outbound['password']} {t.sb_outbound['uuid']} "
            f"hy2 {s.link} пароль p@ss")
    out = diagnostics.scrub(text, sec)
    for bad in ("cHJpdmF0ZWtleX", "awg://", "vpn://", "3f1a0000", "awg.example", "hysteria2://", "p@ss"):
        check(bad not in out, f"в отчёте осталось {bad}: {out[:200]}")
    check(i18n.tr("маскировка «x» не поддерживается") == "маскировка «x» не поддерживается", "по-русски без изменений")


@case("zapret: архив сверяется с GitHub, зеркало не подсовывает чужие программы")
def t_zapret_mirror():
    import hashlib
    import zipfile as zf
    from pult import dpi
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    real_dl, real_rel = netutil.download_file, dpi.latest_release
    try:
        paths = dpi.DpiPaths(os.path.join(tmp, "bin"), os.path.join(tmp, "data"))
        os.makedirs(paths.data_dir, exist_ok=True)
        os.makedirs(os.path.dirname(paths.zapret_dir), exist_ok=True)

        def make_zip(path, exe=b"WINWS-1", top="", version="1.10.4"):
            with zf.ZipFile(path, "w") as z:
                z.writestr(top + "bin/winws.exe", exe)
                z.writestr(top + "bin/WinDivert64.sys", b"DRIVER")
                z.writestr(top + "lists/list-general.txt", "youtube.com\n" + version)
                z.writestr(top + "service.bat", f'set "LOCAL_VERSION={version}"\r\n')
        good = os.path.join(tmp, "good.zip")
        make_zip(good)
        digest = hashlib.sha256(open(good, "rb").read()).hexdigest()
        files = {"https://gh/zapret.zip": good}
        netutil.download_file = lambda url, dest, proxy_port=None, timeout=60, **kw: shutil.copy(files[url], dest)
        rel = {"tag_name": "1.10.3", "assets": [{"name": "zapret.zip", "browser_download_url": "https://gh/zapret.zip",
                                                 "digest": "sha256:" + "0" * 64}]}
        # 1) архив с GitHub не совпал с его контрольной суммой — не ставится
        try:
            dpi.download_zapret(paths, None, rel)
            check(False, "подменённый архив поставился")
        except dpi.DpiError as exc:
            check("контрольной суммой" in str(exc), str(exc))
        check(not os.path.isfile(os.path.join(paths.zapret_dir, "bin", "winws.exe")), "ничего не поставлено")
        # 2) GitHub недоступен и проверенных программ ещё нет — зеркалу не верим
        dpi.latest_release = lambda repo, proxy_port=None: (_ for _ in ()).throw(DpiFail("GitHub не ответил (451)"))
        try:
            dpi.download_zapret(paths, None)
            check(False, "без проверки поставилось с зеркала")
        except dpi.DpiError as exc:
            check("GitHub не ответил" in str(exc) and "без проверки не ставлю" in str(exc), str(exc))
        # 3) правильный архив с GitHub — ставится, программы запоминаются как проверенные
        rel["assets"][0]["digest"] = "sha256:" + digest
        check(dpi.download_zapret(paths, None, rel) == "1.10.3", "версия")
        check(dpi._load_verified(paths).get("bin/winws.exe"), "хеши запомнены")
        # 4) GitHub пропал: зеркало с теми же программами (в своей папке) — обновляет списки
        mirror = os.path.join(tmp, "mirror.zip")
        make_zip(mirror, top="zapret-discord-youtube-1.10.4/", version="1.10.4")
        files[dpi.ZAPRET_MIRROR] = mirror
        check(dpi.download_zapret(paths, None) == "1.10.4", "с зеркала")
        check("1.10.4" in open(os.path.join(paths.zapret_dir, "lists", "list-general.txt")).read(), "списки новые")
        # 5) в зеркале подменили winws.exe — не ставится, рабочая копия цела
        make_zip(mirror, exe=b"EVIL", top="x/", version="1.10.5")
        try:
            dpi.download_zapret(paths, None)
            check(False, "чужой winws.exe поставился")
        except dpi.DpiError as exc:
            check("другие программы" in str(exc) and "winws.exe" in str(exc), str(exc))
        check(open(os.path.join(paths.zapret_dir, "bin", "winws.exe"), "rb").read() == b"WINWS-1", "старая копия цела")
        check(not os.path.isdir(paths.zapret_dir + ".unpack"), "временная папка убрана")
    finally:
        netutil.download_file, dpi.latest_release = real_dl, real_rel
        shutil.rmtree(tmp, ignore_errors=True)


class DpiFail(Exception):
    pass


@case("Журнал подключения: кто и почему подключал и переключал; в отчёте без адресов")
def t_journal():
    from pult import journal
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers(f"vless://76666666-6666-4666-8666-666666666661@fast.example:443{q}#A\n"
                      f"vless://76666666-6666-4666-8666-666666666662@fast2.example:443{q}#B")
        wait_idle(e)
        a, b = e.servers[0], e.servers[1]
        check(e.run_task("Подключение", e.connect, a, lane="conn", user=True), "задача")
        for _ in range(600):
            if e.connected and not e.conn_busy():
                break
            time.sleep(0.05)
        it = e.journal.recent(1)[0]
        check(it["kind"] == "connect" and it["who"] == "user" and it["server"] == "A", f"кнопкой: {it}")
        e.settings["autopilot"] = True
        e.may_switch = lambda reason="": ""  # правила диспетчера — в t_dispatcher
        check(e.run_task("Автопилот: поиск рабочего сервера", e.failover, "сервер перестал отвечать", lane="conn"),
              "очередь подключения свободна")
        for _ in range(1200):  # лестница на медленной машине (облако GitHub) идёт дольше
            if not e.conn_busy():
                break
            time.sleep(0.05)
        it = e.journal.recent(1)[0]
        check(it["who"].startswith("Автопилот") and it["why"] == "сервер перестал отвечать"
              and it["kind"] in ("switch", "hotswap", "reconnect"), f"автопилот: {it}")
        st = e.journal_state()
        check(st["auto_hour"] >= 1 and st["items"][0]["kind_text"], f"для окна: {st['auto_hour']}")
        e.disconnect()
        check(e.journal.recent(1)[0]["kind"] == "disconnect", "отключение")
        bad = links.parse_link(f"vless://76666666-6666-4666-8666-666666666663@dead.example:443{q}#C")
        e._need_xray = lambda: (_ for _ in ()).throw(RuntimeError("ядро не скачано: fast2.example"))
        try:
            e.connect(bad)
        except Exception:
            pass
        del e._need_xray
        fail = e.journal.recent(1)[0]
        check(fail["kind"] == "fail", f"неудача: {fail}")
        # переживает перезапуск, а в отчёте нет адресов и ключей
        again = journal.read(e.paths.data_dir)
        check(len(again) >= 4, f"с диска: {len(again)}")
        text = "\n".join(journal.report_lines(again))
        check("Журнал подключения" in text and "сама программа" in text, text[:200])
        rep = diagnostics.finish(diagnostics.Report(), e)["text"]
        check("Журнал подключения" in rep and "76666666" not in rep and "fast2.example" not in rep, "отчёт")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        HEALTH_PORT.clear()


@case("Диспетчер: при идущих данных не трогает VPN, меняет сервер после 30 с тишины, не чаще раза в 2 минуты")
def t_dispatcher():
    from pult import dispatcher as dsp
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None  # время и данные задаёт тест
        e.settings["autopilot"] = True
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers(f"vless://77777777-7777-4777-8777-777777777771@fast.example:443{q}#A\n"
                      f"vless://77777777-7777-4777-8777-777777777772@fast2.example:443{q}#B")
        wait_idle(e)
        e.connect(e.servers[0])
        clock = [5000.0]
        e._mono = lambda: clock[0]
        runs: list = []
        e.failover_real = e.failover

        def fake_failover(reason):
            if not e.may_switch(reason):
                e.note_auto_switch()
                runs.append(reason)
            else:
                e.deny_note("меняю сервер", e.may_switch(reason))
        # 1. данные идут — проверка связи не прошла, а сервер не меняется и счётчики сбрасываются
        e._rx_at = clock[0]
        check("идут данные" in e.may_switch("x"), e.may_switch("x"))
        e._ping_failures = 1
        real_ping = netutil.http_ping
        netutil.http_ping = lambda *a, **k: {"ok": False, "error": "нет ответа", "ping_ms": None, "delay_ms": None}
        try:
            e._health_check()
            check(e._ping_failures == 0 and not e.conn_busy(), "при идущих данных — не меняем, счётчик сброшен")
            # 2. тишина 10 с — ждём подтверждения (счётчик не сбрасывается: перепроверка через 5 с)
            clock[0] += 10
            e._ping_failures = 1
            e._health_check()
            check(e._ping_failures == 2 and not e.conn_busy(), "тишина 10 с — ещё рано")
            check("тишина меньше" in e.may_switch("x"), e.may_switch("x"))
            # 3. тишина 40 с — можно; вторая смена сразу — нельзя, через 2 минуты — можно
            clock[0] += 30
            check(e.may_switch("x") == "", e.may_switch("x"))
            fake_failover("сервер перестал отвечать")
            check(runs == ["сервер перестал отвечать"], f"смена разрешена: {runs}")
            check("недавно уже меняли" in e.may_switch("x"), e.may_switch("x"))
            clock[0] += dsp.SWITCH_GAP + 1
            fake_failover("снова")
            check(len(runs) == 2, f"через 2 минуты — снова можно: {runs}")
            # сервер «моргает»: третья смена за 15 минут — пауза 5 минут (пока данные недавно были)
            clock[0] += dsp.SWITCH_GAP + 1
            e._rx_at = clock[0] - 40
            check("недавно уже меняли" in e.may_switch("x") and e.switch_gap() == dsp.FLAP_GAPS[0], f"{e.switch_gap()}")
            # связи нет совсем (больше 90 с без данных) — длинная пауза не нужна
            e._rx_at = clock[0] - 200
            check(e.switch_gap() == dsp.SWITCH_GAP and e.may_switch("x") == "", f"{e.switch_gap()} {e.may_switch('x')}")
        finally:
            netutil.http_ping = real_ping
        # 4. ты сам подключил — минуту автоматика молчит
        e._auto_switches.clear()
        e.note_user_conn()
        check("ты только что сам" in e.may_switch("x"), e.may_switch("x"))
        clock[0] += dsp.USER_QUIET_S + 1
        check(e.may_switch("x") == "", e.may_switch("x"))
        # 5. не срочное «применить по-новому» при идущих данных — откладывается, потом применяется
        e._rx_at = clock[0]
        before = len(e.journal.recent(300))
        e.run_task("Применяю автоподбор", e.reconnect, lane="conn")
        for _ in range(100):
            if not e.conn_busy():
                break
            time.sleep(0.05)
        check(e._deferred == "Применяю автоподбор" and len(e.journal.recent(300)) == before, "отложено")
        e._deferred_tick()
        check(e._deferred and not e.conn_busy(), "данные всё ещё идут — ждём")
        clock[0] += dsp.IDLE_S + 1
        e._deferred_tick()
        for _ in range(200):
            if not e.conn_busy():
                break
            time.sleep(0.05)
        it = e.journal.recent(1)[0]
        check(not e._deferred and it["kind"] == "reconnect" and it["why"] == "Применяю автоподбор", f"применено: {it}")
        # срочное (чужая сеть) — сразу, даже при идущих данных
        e._rx_at = clock[0]
        n = len(e.journal.recent(300))
        e.reconnect(urgent=True)
        check(len(e.journal.recent(300)) == n + 1, "срочное — сразу")
        # память сети при работающем подключении не дёргает VPN
        nid = e._net_id()
        e.settings["net_ways"] = {nid: {"server": e.servers[1].key, "fp": "", "mask": 0, "at": time.time()}}
        cur = e.current.key
        e._apply_net_way()
        check(e.current.key == cur, "способ из памяти не применён, пока данные идут")
        st = e.state()
        check(isinstance(st["dispatcher"], dict), "состояние")
        # быстрый старт: в этой сети работал B — большая кнопка сразу берёт его, без перебора
        e.disconnect()
        e._net_cache = ("10.20", time.time())
        nid = e._net_id(cached_only=True)
        e.settings["net_ways"] = {nid: {"server": e.servers[1].key, "fp": "", "mask": 0, "at": time.time()}}
        e.connect_start(e.servers[0])
        it = e.journal.recent(1)[0]
        check(e.current.key == e.servers[1].key and "в этой сети" in it["why"], f"сразу из памяти сети: {it}")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        HEALTH_PORT.clear()


@case("Главный экран: способ (Авто / VPN-сервер / AmneziaWG / Без VPN), ускорение, Discord через VPN")
def t_methods():
    from pult import dpi as dpimod
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers(f"vless://78888888-8888-4888-8888-888888888881@fast.example:443{q}#A\n"
                      f"vless://78888888-8888-4888-8888-888888888882@fast2.example:443{q}#B")
        wait_idle(e)
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        e.settings["autopilot"] = True  # как у обычного пользователя (make_engine его выключает)
        check(e.method() == "auto" and e.state()["method"] == "auto", "по умолчанию — Авто")
        # выбор сервера в списке — это «VPN-сервер»: без автосмены
        ui.dispatch("connect", {"key": e.servers[1].key})
        wait_idle(e)
        for _ in range(100):
            if not e.conn_busy():
                break
            time.sleep(0.05)
        check(e.connected and e.current.key == e.servers[1].key, "подключено к выбранному")
        check(e.method() == "server" and e.settings["autopilot"] is False, f"способ: {e.method()}")
        ui.dispatch("method", {"method": "auto"})
        check(e.method() == "auto" and e.settings["autopilot"] is True and e.connected, "Авто — автопереход снова включён")
        try:
            ui.dispatch("method", {"method": "awg"})
            check(False, "AmneziaWG без конфига выбран")
        except Exception as exc:
            check("конфиг AmneziaWG" in str(exc) and e.method() == "auto", str(exc))
        # движок без серверов (выбран раньше в «Дополнительно») — большая кнопка не ругается, а берёт «Авто»
        e.disconnect()
        e.settings["engine_pick"] = "singbox"
        ui.dispatch("toggle", {})
        for _ in range(100):
            if not e.conn_busy():
                break
            time.sleep(0.05)
        check(e.connected and e.settings["engine_pick"] == "auto" and e.method() == "auto", "нет серверов у движка — «Авто»")
        e.add_servers("# Дом\n" + AWG_CONF)
        wait_idle(e)
        ui.dispatch("method", {"method": "awg"})
        check(e.settings["engine_pick"] == "awg", "AmneziaWG — движок AmneziaWG")
        for _ in range(100):
            if not e.conn_busy():
                break
            time.sleep(0.05)
        ui.dispatch("method", {"method": "auto"})
        check(e.settings["engine_pick"] == "auto", "Авто — снова все серверы")
        # «Автопереход» в настройках и на главном — это способ: выключили — «VPN-сервер», включили — «Авто»
        wait_idle(e)
        ui.dispatch("save_settings", {"autopilot": False})
        m_off = e.method()
        wait_idle(e)
        ui.dispatch("save_settings", {"autopilot": True})
        wait_idle(e)
        check(m_off == "server" and e.method() == "auto" and e.settings["autopilot"], f"Автопереход = способ: {m_off}, {e.method()}")
        try:
            ui.dispatch("method", {"method": "nope"})
            check(False, "неизвестный способ принят")
        except Exception:
            pass
        # Discord: при включённом VPN — через VPN, а не через zapret/ByeDPI; без VPN — через обход
        check(e.connected, "подключено")
        check(not any(d in e.dpi_domains() for d in dpimod.DISCORD_DOMAINS), "VPN включён — Discord не в обходе")
        check(any(d in e.dpi_domains() for d in dpimod.YOUTUBE_DOMAINS), "YouTube — в обходе")
        e.settings["tun_enabled"] = True
        plan = e._route_plan(e.current, e.paths.xray)
        check(any(p.get("app") and "Discord" in p.get("process", []) and p.get("tag") == "proxy" for p in plan),
              "в режиме TUN — Discord целиком (с голосом) через VPN")
        e.settings["tun_enabled"] = False
        e.disconnect()
        check(any(d in e.dpi_domains() for d in dpimod.DISCORD_DOMAINS), "VPN выключен — Discord снова через обход")
        e.settings["discord_via_vpn"] = False
        e.connect(e.servers[0])
        check(any(d in e.dpi_domains() for d in dpimod.DISCORD_DOMAINS), "настройка выключена — как раньше")
        # «Без VPN»: на Windows — VPN выключается, ускорение включается; там, где ускорения нет, — понятная ошибка
        calls = []
        e.dpi_supported = True
        e.set_dpi = lambda vals: calls.append(("set", dict(vals))) or True
        e.setup_dpi = lambda: calls.append(("setup",)) or ""
        e.settings.update(zapret_enabled=False, byedpi_role="off", dpi_main="")
        e.method_off()
        check(not e.connected and ("setup",) in calls and e.dpi_main() == "zapret" and e.dpi_fallback()
              and e.settings["byedpi_role"] == "backup", f"Без VPN: {calls}, {e.dpi_main()}")
        # 1.26.1: в списке «Способ» выбран ByeDPI (главный ByeDPI, запасной Zapret) — «Без VPN» это не перебивает
        calls.clear()
        e.settings.update(zapret_enabled=True, byedpi_role="main", dpi_main="")
        e.method_off()
        check(not any(c[0] == "set" for c in calls) and ("setup",) in calls, f"ByeDPI главный остаётся: {calls}")
        check(e.method() == "auto", "способ меняет только кнопка (method_off сам его не трогает)")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        HEALTH_PORT.clear()


@case("TUN не держится → сам системный прокси: падения движка, «сервер не отвечает» сразу после TUN, выбор заново")
def t_tun_fallback():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers(f"vless://79999999-9999-4999-8999-999999999991@fast.example:443{q}#A")
        wait_idle(e)
        srv = e.servers[0]
        e.tun_supported = True
        e.xray_ver = "26.11.9"
        e.settings.update(tun_enabled=True, tun_engine="auto", tun_engine_auto="")
        check(e._tun_engines(srv) == ["xray", "singbox", "tun2proxy"], f"по умолчанию — все движки: {e._tun_engines(srv)}")
        # движок упал дважды за 10 минут — час его не пробуем, «Авто» берёт следующий
        e._tun_failed("singbox", "движок остановился: FATAL")
        check("singbox" in e._tun_engines(srv), "одно падение — ещё не повод")
        e._tun_failed("singbox", "движок остановился: FATAL")
        check(e._tun_engines(srv) == ["xray", "tun2proxy"] and "FATAL" in e._tun_skipped("singbox"),
              f"два падения — sing-box пропускается: {e._tun_engines(srv)}")
        # подключились в TUN, и сервер сразу «не отвечает» (проверка идёт мимо TUN) — виноват TUN: переподключение без него
        e.settings["tun_enabled"] = False
        e.connect(srv)
        e.settings["tun_enabled"] = True
        tasks = []
        e.run_task = lambda title, func, *a, **kw: tasks.append((title, func.__name__)) or True
        e.tun_active, e._tun_up_at, e._ping_failures = "xray", time.time(), 2
        e._rx_at = -1e9
        check(e._tun_broken_check() and tasks == [("Переподключение", "_tun_reconnect")]
              and e._tun_engines(srv) == [], f"TUN сломал соединения ядра → без TUN: {tasks}, {e._tun_engines(srv)}")
        # «сервер не отвечает» через 10 минут после включения TUN — это сервер, а не TUN
        tasks.clear()
        e._tun_skip.clear()
        e._tun_up_at, e._ping_failures = time.time() - 600, 2
        check(not e._tun_broken_check() and not tasks, "поздний сбой — не повод выключать TUN")
        e.tun_active = ""
        del e.run_task
        # все движки пропускаются — подключение идёт через системный прокси, в окне — понятная проблема
        for x in tun.ENGINES:
            e._tun_skip[x] = (time.time() + 3600, "сайты не открываются")
        e.connect(srv)
        probs = {p["key"]: p for p in e.problems_list()}
        check(e.connected and not e.tun_active and "tun" in probs and "системный прокси" in probs["tun"]["title"],
              f"без TUN и с объяснением: {e.tun_active!r}, {list(probs)}")
        # человек сам выбрал движок или снова включил TUN — пробуем заново
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        wait_idle(e)
        ui.dispatch("save_settings", {"tun_engine": "singbox"})
        check(not e._tun_skip, "свой выбор движка снимает пропуск")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Автонастройка по одной подписке: проверяет только её, «Авто» держится её, ничего не работает — берёт остальные")
def t_auto_scope():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_check_all = engmod.services.check_all
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers(f"vless://71111111-1111-4111-8111-111111111111@sa1.example:443{q}#A1\n"
                      f"vless://72222222-2222-4222-8222-222222222222@sa2.example:443{q}#A2\n"
                      f"vless://73333333-3333-4333-8333-333333333333@sb1.example:443{q}#B1")
        wait_idle(e)
        by = {x.name: x for x in e.servers}
        by["B1"].sub_id = "subB"  # будто из другой подписки
        e.test_all()
        check(e.auto_scope() == "" and len(e.pool()) == 3, "по умолчанию — все подписки")
        e.set_auto_scope("subB")
        check(all(x.sub_id == "subB" for x in e.pool()) and e.best() is by["B1"], f"только своя подписка: {[x.name for x in e.pool()]}")
        check(e.state()["settings"]["auto_scope"] == "subB", "окно видит выбранную подписку")
        by["B1"].result = dict(by["B1"].result, ok=False)
        check(len(e.pool()) == 3, "в подписке ничего не работает — «Авто» берёт остальные, а не остаётся без VPN")
        by["B1"].result["ok"] = True
        try:
            e.set_auto_scope("nope")
            check(False, "несуществующая подписка принята")
        except RuntimeError:
            pass
        # «Автонастройка» в подписке, где всё мёртвое: проверяет остальные и подключается к ним
        engmod.services.check_all = lambda paths, svcs=None, on_result=None, stop_event=None: {}
        e.update_geo = lambda *a, **k: None
        DEAD.add("sb1.example")
        e.auto_setup()
        check(e.connected and e.current.name in ("A1", "A2"), f"подписка не работает — подключено к другой: {e.current.name if e.current else None}")
        DEAD.discard("sb1.example")
        # из окна: «Автонастройка ▾» → «Во всех подписках»
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        wait_idle(e)
        e.auto_setup = lambda: None
        ui.dispatch("auto", {"sub": ""})
        wait_idle(e)
        check(e.auto_scope() == "" and e.settings["auto_scope"] == "", "выбор «во всех подписках» из окна")
    finally:
        engmod.services.check_all = old_check_all
        DEAD.discard("sb1.example")
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Память сети: сеть узнаётся по роутеру, без интернета; после смены пути — очистка кэша DNS")
def t_net_local():
    from pult import netprofile
    route = ("IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n"
             "          0.0.0.0          0.0.0.0         On-link      172.19.0.1      5\n"
             "          0.0.0.0          0.0.0.0      10.10.0.1    10.10.0.2      3\n"
             "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.50     35\n")
    arp = {"10.10.0.1": "", "192.168.1.1": "Interface: 192.168.1.50 --- 0x5\n  Internet Address      Physical Address      Type\n"
           "  192.168.1.1           a0-b1-c2-d3-e4-f5     динамический\n"}

    def runner(cmd):
        return route if cmd[0] == "route" else arp.get(cmd[-1], "")
    a = netprofile.local_id(runner)
    check(netprofile.parse_gateways(route) == ["10.10.0.1", "192.168.1.1"] and len(a) == 12
          and a == netprofile.local_id(runner), "шлюз — роутер (у TUN своего MAC нет), хеш короткий и постоянный")
    arp["192.168.1.1"] = arp["192.168.1.1"].replace("a0-b1", "a0-b2")
    check(netprofile.local_id(runner) != a, "другой роутер — другая сеть")
    check(netprofile.local_id(lambda cmd: "") == "", "не узнать — пусто (тогда как раньше, по провайдеру)")
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.net_profile = {"kind": "wifi", "ssid": "Home"}
        e._net_cache = None
        e._network_key = lambda: (_ for _ in ()).throw(AssertionError("в интернет ходить не нужно"))
        e._net_local = lambda: a
        n1 = e._net_id(cached_only=True)
        check(len(n1) == 12 and n1 == e._net_id(), "память сети работает сразу после запуска — без запроса в интернет")
        flushed = []
        e.flush_dns = lambda: flushed.append(1) or True
        e._last_path_sig = None
        e._after_path_change()
        check(not flushed, "первое подключение — кэш DNS не трогаем")
        e.tun_active = "tun2proxy"
        e._after_path_change()
        e._after_path_change()
        check(flushed == [1] and any("кэш DNS Windows очищен" in x for x in e.logs),
              "сменился путь (прокси → TUN) — кэш DNS очищен один раз")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Автонастройка 1.32: сразу лучший из прошлых, «Экономия» → «Всё через VPN», автоподбор сайтов, обход — в фоне")
def t_auto_quick():
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_check_all = engmod.services.check_all
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers(f"vless://71111111-1111-4111-8111-111111111111@qa1.example:443{q}#Q1\n"
                      f"vless://72222222-2222-4222-8222-222222222222@qa2.example:443{q}#Q2")
        wait_idle(e)
        engmod.services.check_all = lambda paths, svcs=None, on_result=None, stop_event=None: {}
        e.update_geo = lambda *a, **k: None
        e._auto_setup_dpi = lambda: ""
        e.auto_setup()
        wait_idle(e)
        best = e.best()
        e.disconnect()
        wait_idle(e)
        # вторая автонастройка: сервер из прошлой проверки включается ещё до проверки всех
        order = []
        real_test_all = e.test_all

        def slow_test_all(lst, early=False):
            order.append(("test", e.connected or e.conn_busy()))
            return real_test_all(lst, early=early)

        e.test_all = slow_test_all
        e.settings["mode"] = "smart"
        e.settings["auto_routes"] = False
        calls = {"n": 0}

        def fake_services():
            calls["n"] += 1
            if e.settings.get("mode") == "smart":
                return {"Telegram": {"current": {"state": services.BLOCKED}}}
            return {"Telegram": {"current": {"state": services.OK}}}

        e.check_services = fake_services
        e.autofix = lambda results: []
        e.auto_setup()
        wait_idle(e)
        text = "\n".join(e.logs)
        check(f"сразу включаю «{best.name}» — лучший по прошлой проверке" in text, "быстрый старт: лучший из прошлых")
        check(order and order[0][1], "к началу проверки серверов VPN уже включается")
        check(e.settings["mode"] == "vpn" and e.settings["ru_direct"] and "в «Экономии» не открываются Telegram" in text,
              f"«Экономия» не работает — автонастройка ставит «Всё через VPN»: {e.settings['mode']}")
        check(e.settings["auto_routes"] and "включён автоподбор для сайтов" in text, "автоподбор для сайтов включён")
        check("все сервисы работают" in text.split("Автонастройка готова")[-1], "после смены режима сервисы проверены заново")
        # человек сам выбрал «Экономию» и сервер во время автонастройки — режим не трогаем
        e.settings["mode"] = "smart"
        e.test_all = lambda lst, early=False: (e.note_user_conn(), real_test_all(lst, early=early))[1]
        e.auto_setup()
        wait_idle(e)
        check(e.settings["mode"] == "smart", "выбор человека во время автонастройки не перебит")
        # обход замедлений — в фоне: автонастройка его не ждёт
        e.dpi_supported = True
        e.settings.update(zapret_enabled=True, zapret_strategy="", dpi_bg_pick=True)
        picked = []
        e._auto_setup_dpi = lambda: (time.sleep(0.5), picked.append(1), "zapret — X")[2]
        e.test_all = real_test_all
        t0 = time.monotonic()
        e.auto_setup()
        dt = time.monotonic() - t0
        check(not picked and dt < 5, f"автонастройка не ждёт подбора: {dt:.1f} с")
        for _ in range(100):
            if picked:
                break
            time.sleep(0.05)
        wait_idle(e)
        check(picked and "Обход замедлений подобран в фоне: zapret — X." in "\n".join(e.logs), "подбор прошёл отдельной задачей")
    finally:
        engmod.services.check_all = old_check_all
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Автонастройка: сразу включает рабочий сервер; что человек выбрал сам — остаётся; «Остановить» — быстро")
def t_auto_early():
    import threading as th
    from concurrent.futures import ThreadPoolExecutor
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_check_all = engmod.services.check_all
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers(f"vless://71111111-1111-4111-8111-111111111111@ea1.example:443{q}#E1\n"
                      f"vless://72222222-2222-4222-8222-222222222222@ea2.example:443{q}#E2\n"
                      f"vless://73333333-3333-4333-8333-333333333333@ea3.example:443{q}#E3")
        wait_idle(e)
        by = {x.name: x for x in e.servers}
        engmod.services.check_all = lambda paths, svcs=None, on_result=None, stop_event=None: {}
        e.update_geo = lambda *a, **k: None
        e._auto_setup_dpi = lambda: ""  # обход замедлений (на Windows — настоящая загрузка zapret) здесь не нужен
        check(not e.connected, "до автонастройки VPN выключен")
        e.auto_setup()
        wait_idle(e)
        text = "\n".join(e.logs)
        check("сразу включаю рабочий сервер" in text, "первый ответивший сервер включается сразу, не дожидаясь конца проверки")
        check(e.connected and e.current is e.best(), f"в конце — лучший сервер: {e.current and e.current.name}")
        # человек сам выбрал сервер, пока шла автонастройка, — его выбор остаётся
        e.disconnect()
        wait_idle(e)
        real_speed = e.speed_top

        def user_picks(n):
            e.note_user_conn()
            e.set_method("server")
            e.connect(by["E3"])
        e.speed_top = user_picks
        e.auto_setup()
        e.speed_top = real_speed
        wait_idle(e)
        check(e.connected and e.current is by["E3"] and e.method() == "server",
              f"выбор человека во время автонастройки не перебит: {e.current and e.current.name}, способ {e.method()}")
        check("ты сам выбрал «E3»" in "\n".join(e.logs), "в журнале — почему сервер не сменён")
        # «Остановить» во время долгих замеров: не ждём их конца
        stop = th.Event()
        pool = ThreadPoolExecutor(max_workers=2)
        futs = {pool.submit(time.sleep, 5): 1, pool.submit(time.sleep, 5): 2}
        th.Timer(0.3, stop.set).start()
        t0 = time.monotonic()
        got = list(tester._completed(futs, stop))
        dt = time.monotonic() - t0
        pool.shutdown(wait=False, cancel_futures=True)
        check(got == [None] and dt < 1.0, f"проверка серверов останавливается сразу: {dt:.2f} с")
        engmod.services.check_all = old_check_all
        old_cs = services.check_service
        services.check_service = lambda svc, port: (time.sleep(5), {"state": services.OK, "detail": "", "ms": 1})[1]
        stop2 = th.Event()
        th.Timer(0.3, stop2.set).start()
        t0 = time.monotonic()
        services.check_all({"direct": None}, services.SERVICES[:3], stop_event=stop2)
        dt = time.monotonic() - t0
        services.check_service = old_cs
        check(dt < 1.5, f"проверка сервисов останавливается сразу: {dt:.2f} с")
    finally:
        engmod.services.check_all = old_check_all
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Фон: пока VPN работает, программа не запускает других программ (10 минут за секунду)")
def t_quiet_background():
    import subprocess as sp
    from pult import netwatch
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    real_popen = sp.Popen
    launches: list = []

    class CountingPopen(real_popen):
        def __init__(self, args, *a, **kw):
            launches.append(args if isinstance(args, str) else " ".join(map(str, args))[:80])
            super().__init__(args, *a, **kw)
    try:
        e = make_engine(tmp)
        e._closing = True  # свой монитор не нужен: секунды «прокручивает» сам тест
        e.startup()
        e.add_servers(f"vless://74444444-4444-4444-8444-444444444444@fast.example:443"
                      f"?security=reality&pbk=K&sni=a.com&type=tcp#Q")
        wait_idle(e)
        e.connect(e.servers[0])
        check(e.connected, "подключение")
        check(e.ports.get("metrics") in METRICS, "ядро открыло страницу метрик")
        clock = [1000.0]
        e._mono = lambda: clock[0]
        e.ui_clients = 1
        netwatch._state["ok"] = True  # как в Windows: о смене сети сообщает система
        STATSQUERY["n"] = 0
        pings: list = []
        real_ping = netutil.http_ping

        def counting_ping(*a, **kw):
            pings.append(kw.get("rounds"))
            return real_ping(*a, **kw)
        netutil.http_ping = counting_ping
        sp.Popen = CountingPopen
        for tick in range(1, 601):
            clock[0] += 1
            e._monitor_tick(tick)
            for _ in range(200):  # проверка связи идёт в своём потоке — дождаться её
                if not e._health_running:
                    break
                time.sleep(0.01)
        sp.Popen = real_popen
        netutil.http_ping = real_ping
        late = launches[1:] if launches and "netsh" in launches[0] else launches
        check(not late, f"за 10 минут запущены программы: {late[:5]}")
        check(STATSQUERY["n"] == 0, f"скорость читалась запуском xray.exe {STATSQUERY['n']} раз")
        check(e.live.get("proxy_down", 0) > 0, "скорость в окне считается со страницы метрик")
        # проверка связи: не чаще раза в 20 с и одним запросом (было: каждые 5 с по три)
        check(len(pings) <= 31 and all(r == 1 for r in pings), f"проверок связи: {len(pings)}, запросов: {pings[:3]}")
        # данные с сервера идут — лишних проверок нет (пинг в окне — раз в минуту)
        pings.clear()
        netutil.http_ping = counting_ping
        for tick in range(601, 901):
            clock[0] += 1
            e._rx_at = clock[0]
            e._monitor_tick(tick)
            for _ in range(200):
                if not e._health_running:
                    break
                time.sleep(0.01)
        netutil.http_ping = real_ping
        check(len(pings) <= 6, f"при идущих данных проверок связи: {len(pings)} за 5 минут")
        # старое ядро без страницы метрик — скорость всё равно видна (по-старому, но реже)
        e.disconnect()
        FAKE_OLD_CORE["on"] = True
        e.connect(e.servers[0])
        for tick in range(1, 31):
            clock[0] += 1
            e._monitor_tick(tick)
        check(e._metrics_fail >= e.METRICS_GIVE_UP and STATSQUERY["n"] > 0, "запасной способ — statsquery")
        check(STATSQUERY["n"] <= 3 + 30 // 2, f"statsquery: {STATSQUERY['n']}")
    finally:
        sp.Popen = real_popen
        FAKE_OLD_CORE.clear()
        netwatch._state["ok"] = False
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        HEALTH_PORT.clear()


@case("Движки: мост sing-box (TUIC), выбор движка, AmneziaWG через помощника с проверкой параметров")
def t_engines():
    from pult import admin_helper, amneziawg, ladder, singbox
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        e = make_engine(tmp)
        e.startup()
        _write_tool(e.tun_paths.singbox, FAKE_TOOL)  # sing-box «скачан» (сам файл не запускается: ядро — имитация)
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers("\n".join([
            f"vless://71111111-1111-4111-8111-111111111111@fast.example:443{q}#Vless",
            "tuic://72222222-2222-4222-8222-222222222222:pw@tuic.example:443?sni=t.example#Tuic",
            "tuic://73333333-3333-4333-8333-333333333333:pw@dead.example:443?sni=t.example#TuicDead",
            "hysteria2://pw@hy.example:443?sni=h.example#Hy",
        ]))
        e.add_servers("# Дом\n" + AWG_CONF)
        e.add_servers("vless://75555555-5555-4555-8555-555555555555@selfsigned.example:443?type=ws&security=tls"
                      "&sni=s.example&allowInsecure=1#Self")
        wait_idle(e)
        by = {x.name: x for x in e.servers}
        check(set(by) == {"Vless", "Tuic", "TuicDead", "Hy", "Дом", "Self"}, f"серверы: {sorted(by)}")
        n = len(e.servers)
        dup = links.parse_link(by["Vless"].link)
        dup.sub_id = by["Vless"].sub_id
        e._set_servers(list(e.servers) + [dup])  # тот же сервер второй раз
        check(len(e.servers) == n, "повтор сервера в списке убирается")
        SINGBOX_CONFIGS.clear()
        e.test_all()
        check(by["Tuic"].result.get("ok") and not by["TuicDead"].result.get("ok") and by["Hy"].result.get("ok"),
              f"проверка через мост: {by['Tuic'].result} / {by['TuicDead'].result}")
        check(SINGBOX_CONFIGS and {o["type"] for o in SINGBOX_CONFIGS[0]["outbounds"]} >= {"tuic"}, "временный мост sing-box")
        check(not by["Дом"].result, "AmneziaWG не проверяется ядром")
        pin = e.settings["cert_pins"].get(by["Self"].key, "")
        check(by["Self"].result.get("ok") and len(pin) == 64, f"«не проверять сертификат» → отпечаток снят: {by['Self'].result}")
        e.connect(by["Self"])
        with open(e.paths.run_config, encoding="utf-8") as f:
            run_cfg = f.read() if not xray.WIPE_CONFIGS else ""
        check(e.connected and (not run_cfg or (pin in run_cfg and "allowInsecure" not in run_cfg)), "ядро получило отпечаток")
        e.disconnect()
        st = e.state()
        check(st["engine"]["counts"] == {"auto": 5, "xray": 2, "hy2": 1, "singbox": 2, "awg": 1}, f"счёт: {st['engine']}")
        info = {x["name"]: x for x in st["servers"]}
        check(info["Tuic"]["kind"] == "singbox" and info["Дом"]["code"] == "awg" and info["Hy"]["protocol"] == "Hysteria2",
              f"окно: {info['Tuic']['kind']} {info['Дом']['code']} {info['Hy']['protocol']}")
        # движок «sing-box»: только TUIC/AnyTLS; подключение — ядро Xray ведёт в мост
        e.set_engine_pick("singbox")
        check({x.name for x in e.pool()} == {"Tuic", "TuicDead"}, "пул движка")
        target = e.toggle_target()
        check(target is by["Tuic"], f"лучший сервер движка: {target and target.name}")
        e.connect(target)
        HEALTH_PORT["port"] = e.ports["health"]
        check(e.connected and e.bridge.alive() and by["Tuic"].sidecar_port == e.bridge.ports[by["Tuic"].key], "мост поднят")
        check(e._data_ok()["ok"], "данные идут через Xray → мост → TUIC")
        check(not e._hot_swap(by["Vless"]), "через мост — только переподключение, не замена на лету")
        e.connect(by["Vless"])
        fo = e._failover_for(by["Vless"], e.paths.exe_for(by["Vless"]))
        check(fo and e.bridge.alive() == (fo[0]["server"].engine == "singbox"),
              "мост работает, только если запасной сервер внутри ядра — TUIC")
        e.settings["failover"] = False
        e.connect(by["Vless"])
        check(e.connected and not e.bridge.alive(), "мост остановлен, когда не нужен")
        e.settings["failover"] = True
        e.connect(by["Tuic"])
        e.disconnect()
        check(not e.bridge.alive(), "мост выключается вместе с VPN")
        # движок «Xray» и «Авто»: в «Авто» нет AmneziaWG; лестница сначала пробует другой транспорт
        e.set_engine_pick("xray")
        check([x.name for x in e.pool()] == ["Vless", "Self"], f"пул Xray: {[x.name for x in e.pool()]}")
        e.set_engine_pick("auto")
        check("Дом" not in {x.name for x in e.pool()}, "AmneziaWG не входит в «Авто»")
        check(ladder.transport_of(by["Hy"]) == "udp" and ladder.transport_of(by["Vless"]) == "tcp", "транспорт для лестницы")
        # AmneziaWG: помощник с правами проверяет программу и параметры; клиент — имитация
        helper = admin_helper.Helper("t", {}, 0, e.paths.data_dir)
        tunnel = {"on": False, "calls": []}

        def fake_exec(cmd, timeout):
            tunnel["calls"].append(cmd[1:])
            if cmd[1] == "/installtunnelservice":
                with open(cmd[2], encoding="utf-8") as f:
                    tunnel["conf"] = f.read()
                tunnel["on"] = True
            else:
                tunnel["on"] = False
            import subprocess
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        helper._exec = fake_exec
        helper.awg_exe = lambda: os.path.join(tmp, "AmneziaWG", "amneziawg.exe")
        check(helper.run("xray", ["/installtunnelservice", "x.conf"])["error"] == "запрещённая программа", "только AmneziaWG")
        outside = os.path.join(tmp, "evil.conf")
        with open(outside, "w") as f:
            f.write(AWG_CONF)
        check(not helper.run("awg", ["/installtunnelservice", outside])["ok"], "конфиг вне папки data не принимается")
        check(not helper.run("awg", ["/uninstalltunnelservice", "a b;c"])["ok"], "имя туннеля проверяется")
        check(not helper.run("awg", ["/installtunnelservice", e.awg.conf_path, "x"])["ok"], "лишние параметры")
        os.makedirs(e.awg.folder, exist_ok=True)
        with open(e.awg.conf_path, "w", encoding="utf-8") as f:
            f.write(AWG_CONF + "PostUp = calc.exe\n")
        r = helper.run("awg", ["/installtunnelservice", e.awg.conf_path])
        check(not r["ok"] and "PreUp/PostUp" in r["error"], f"команды в конфиге запрещены: {r}")
        check(not tunnel["calls"], "ни одна запрещённая команда не дошла до клиента")
        e.awg.write_conf(AWG_CONF + "PostUp = calc.exe\n")
        with open(e.awg.conf_path, encoding="utf-8") as f:
            check("PostUp" not in f.read(), "программа сама выкидывает PostUp")
        e.admin.run = lambda kind, args, timeout=40.0: helper.run(kind, args)
        e.awg.client = helper.awg_exe()
        e.awg.running = lambda: tunnel["on"]
        e.connect(by["Vless"])
        e.set_engine_pick("awg")
        check(e.toggle_target() is by["Дом"], "большая кнопка в режиме AmneziaWG")
        e.connect(by["Дом"])  # то же, что «connect» в окне
        check(e.awg_active is by["Дом"] and not e.connected and tunnel["on"], "AmneziaWG включён, Xray выключен")
        check("PrivateKey" in tunnel.get("conf", "") and tunnel["calls"][-1][0] == "/installtunnelservice", "клиент получил конфиг")
        st = e.state()
        check(st["awg"]["active"] == by["Дом"].key and st["awg"]["name"] == "Дом", f"окно: {st['awg']}")
        check(any(x["current"] for x in st["servers"] if x["name"] == "Дом"), "сервер отмечен текущим")
        e.disconnect_awg()
        check(not e.awg_active and not tunnel["on"] and not os.path.exists(e.awg.conf_path), "выключен, ключ стёрт")
        check(tunnel["calls"][-1] == ["/uninstalltunnelservice", amneziawg.TUNNEL], "выключение командой клиента")
        # туннель выключили в самом клиенте — программа это видит
        e.connect_awg(by["Дом"])
        tunnel["on"] = False
        e.awg_watch()
        check(not e.awg_active and any(p["key"] == "awg_down" for p in e.problems_list()), "«AmneziaWG остановился»")
        # клиента нет и «Свой движок AmneziaWG» выключен — понятная ошибка и ссылка на загрузку
        e.awg.client = ""
        e.awg.refresh = lambda: ""
        e.settings["awg_auto_engine"] = False
        try:
            e.connect(by["Дом"])
            check(False, "без клиента AmneziaWG — ошибка")
        except RuntimeError as exc:
            check("Свой движок AmneziaWG" in str(exc), str(exc))
        check(e.state()["awg"]["client"] is False and "amneziawg-windows-client" in e.state()["awg"]["download"], "ссылка")
        e.settings["awg_auto_engine"] = True
        # мост не поднялся (sing-box нет и не скачался) — TUIC честно не подключается, остальное работает
        os.remove(e.tun_paths.singbox)
        e._fetch_any = lambda job, what: (_ for _ in ()).throw(RuntimeError("no network"))
        try:
            e.connect(by["Tuic"])
            check(False, "TUIC без sing-box подключился")
        except RuntimeError as exc:
            check("sing-box" in str(exc), str(exc))
        e.settings["engine_pick"] = "auto"
        e.connect(by["Vless"])
        check(e.connected, "Xray работает и без sing-box")
        e.disconnect()
        check(singbox.bridged([by["Tuic"], by["Vless"]]) == [by["Tuic"]], "кто идёт через мост")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        HEALTH_PORT.clear()


@case("Свой движок AmneziaWG на ПК: официальный установщик без установки, подпись Amnezia, контрольная сумма GitHub")
def t_awg_engine():
    from pult import admin_helper, amneziawg, dpi, netutil
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    saved = (dpi.latest_release, netutil.download_file)
    try:
        e = make_engine(tmp)
        pf = os.path.join(tmp, "ProgramFiles")
        own = os.path.join(pf, "VEDOMYJ", "AmneziaWG")
        helper = admin_helper.Helper("t", {}, 0, e.paths.data_dir)
        helper.own_awg_dir = lambda: own
        amz = "Valid|Privacy Technologies OU|CN=Privacy Technologies OU, O=Privacy Technologies OU, S=Harjumaa, C=EE"
        wg = "Valid|WireGuard LLC|CN=WireGuard LLC, O=WireGuard LLC, L=Boulder, S=Colorado, C=US"
        sigs = {"msi": amz, "exe": amz, "dll": wg}
        helper.signature = lambda path: sigs["msi" if path.endswith(".msi") else path.rsplit(".", 1)[-1]]
        runs = []

        def fake_msiexec(msi, target, timeout):
            runs.append((msi, target))
            check(_norm_in(msi, os.path.dirname(own)), "msiexec получает копию установщика из папки администратора")
            d = os.path.join(target, "AmneziaWG")
            os.makedirs(d)
            for name, body in (("amneziawg.exe", b"MZexe"), ("awg.exe", b"MZawg"), ("wintun.dll", b"MZdll")):
                with open(os.path.join(d, name), "wb") as f:
                    f.write(body)
            with open(os.path.join(target, os.path.basename(msi)), "wb") as f:
                f.write(b"copy")
            return 0

        helper.msiexec_unpack = fake_msiexec
        folder = os.path.join(e.paths.data_dir, "awg")
        os.makedirs(folder, exist_ok=True)
        msi = os.path.join(folder, "amneziawg-amd64-3.1.0.msi")
        with open(msi, "wb") as f:
            f.write(b"MSI" * 100)
        # параметры: только наш установщик из папки data/awg, с правильным именем
        outside = os.path.join(tmp, "amneziawg-amd64-3.1.0.msi")
        shutil.copy(msi, outside)
        check("вне папки" in helper.run("awg_unpack", [outside])["error"], "установщик вне папки программы — нет")
        bad = os.path.join(folder, "evil.msi")
        shutil.copy(msi, bad)
        check("вне папки" in helper.run("awg_unpack", [bad])["error"], "чужое имя установщика — нет")
        check(helper.run("awg_unpack", [msi, "x"])["error"] == "неверные параметры", "лишние параметры")
        check(not runs, "msiexec не запускался")
        # подпись установщика не Amnezia — не распаковывается
        sigs["msi"] = "Valid|Evil|CN=Evil, O=Privacy Technologies OU, C=XX"
        r = helper.run("awg_unpack", [msi])
        check(not r["ok"] and "подписи Amnezia" in r["error"] and not runs, f"чужая подпись: {r}")
        sigs["msi"] = "NotSigned||"
        check(not helper.run("awg_unpack", [msi])["ok"], "без подписи — нет")
        sigs["msi"] = sigs["exe"]
        # подпись exe внутри — тоже проверяется
        sigs["exe"] = "HashMismatch|Privacy Technologies OU|CN=Privacy Technologies OU, O=Privacy Technologies OU, C=EE"
        r = helper.run("awg_unpack", [msi])
        check(not r["ok"] and "подписи" in r["error"] and not os.path.exists(own), f"подменённый exe: {r}")
        sigs["exe"] = sigs["msi"]
        sigs["dll"] = "Valid|Someone Else LLC|CN=Someone Else LLC, C=US"
        check(not helper.run("awg_unpack", [msi])["ok"], "dll с чужой подписью — нет")
        sigs["dll"] = wg
        r = helper.run("awg_unpack", [msi])
        check(r["ok"] and sorted(os.listdir(own)) == ["amneziawg.exe", "awg.exe", "wintun.dll"], f"распакован: {r}")
        left = sorted(os.listdir(os.path.dirname(own)))
        check(left == ["AmneziaWG"], f"временные папки и копия установщика убраны: {left}")
        # повторная распаковка (новая версия) заменяет старый движок
        with open(os.path.join(own, "old.txt"), "w") as f:
            f.write("old")
        check(helper.run("awg_unpack", [msi])["ok"] and not os.path.exists(os.path.join(own, "old.txt")), "обновление движка")
        check(admin_helper.signed_by(amz, admin_helper.AWG_SIGNERS), "подпись Amnezia")
        check(not admin_helper.signed_by("Valid|Privacy Technologies OU Fake|CN=Privacy Technologies OU Fake",
                                         admin_helper.AWG_SIGNERS), "похожее имя подписчика — нет")
        check(not admin_helper.signed_by("Valid|x, O=Privacy Technologies OU|CN=\"x, O=Privacy Technologies OU\"",
                                         admin_helper.AWG_SIGNERS), "имя, спрятанное в CN, — нет")
        check(not admin_helper.signed_by("Error|", admin_helper.AWG_SIGNERS) and not admin_helper.signed_by("", admin_helper.AWG_SIGNERS),
              "подпись не прочиталась — нет")
        # программа: скачать официальный установщик, сверить сумму GitHub, отдать помощнику
        body = b"official-msi" * 1000
        digest = hashlib.sha256(body).hexdigest()
        rel = {"tag_name": "3.1.0", "assets": [
            {"name": "amneziawg-arm64-3.1.0.msi", "browser_download_url": "https://example.invalid/arm.msi", "digest": "sha256:00"},
            {"name": "amneziawg-amd64-3.1.0.msi", "browser_download_url": "https://example.invalid/amd.msi", "digest": "sha256:" + digest},
            {"name": "amneziawg-amd64-3.1.0.msi.sig", "browser_download_url": "https://example.invalid/x"}]}
        check(amneziawg.pick_msi(rel, "amd64")["browser_download_url"].endswith("amd.msi"), "установщик для amd64")
        check(amneziawg.pick_msi(rel, "x86") == {}, "нет нужного — пусто")
        got = []

        def fake_dl(url, dest, proxy_port=None, timeout=60.0, progress=None):
            got.append(url)
            with open(dest, "wb") as f:
                f.write(body if url.endswith("amd.msi") else b"bad")
            return len(body)

        dpi.latest_release = lambda repo, port=None: rel
        netutil.download_file = fake_dl
        e._fetch_any = lambda job, what: job(None)
        seen = {}

        def fake_admin(kind, args, timeout=40.0):
            seen["kind"], seen["args"] = kind, list(args)
            with open(args[0], "rb") as f:
                seen["body"] = f.read()
            return helper.run(kind, args) if kind == "awg_unpack" else {"ok": True}

        e.admin.run = fake_admin
        e.awg.client = ""
        e.awg.refresh = lambda: os.path.join(own, "amneziawg.exe") if os.path.isfile(os.path.join(own, "amneziawg.exe")) else ""
        shutil.rmtree(own)
        old_arch = amneziawg.arch
        amneziawg.arch = lambda: "amd64"
        try:
            tag = e.awg_engine_get()
        finally:
            amneziawg.arch = old_arch
        check(tag == "3.1.0" and got == ["https://example.invalid/amd.msi"], f"скачан официальный установщик: {got}")
        check(seen["kind"] == "awg_unpack" and seen["body"] == body, "помощник получил проверенный файл")
        check(not os.path.exists(seen["args"][0]), "скачанный установщик удалён")
        check(e.settings["awg_engine_ver"] == "3.1.0", "версия движка запомнена")
        # сумма не совпала — помощник даже не спрашивается
        rel["assets"][1]["digest"] = "sha256:" + "0" * 64
        seen.clear()
        try:
            e.awg_engine_get()
            check(False, "повреждённый установщик принят")
        except RuntimeError as exc:
            check("контрольная сумма" in str(exc) and not seen, str(exc))
        # «Свой движок» в окне: клиента нет, но движок скачается сам — кнопка не просит ставить программу
        e.awg.client = ""
        e.awg.refresh = lambda: ""
        e.settings["awg_auto_engine"] = True
        st = amneziawg.AwgMixin.awg_state(e)
        check(st["client"] is (sys.platform == "win32") and st["engine"] == "", f"окно: {st}")
    finally:
        dpi.latest_release, netutil.download_file = saved
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("«Выгрузить процессы»: всё выключается, закрываются только наши зависшие процессы (по пути), с правами — помощником")
def t_unload():
    from pult import unload, admin_helper
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    saved = (unload.list_processes, unload.kill)
    try:
        e = make_engine(tmp)
        own = e.own_exes()
        other = os.path.join(tmp, "OtherVPN", "xray.exe")  # чужой xray.exe с тем же именем — не трогаем
        procs = [(101, own[0]), (102, other), (103, e.tun_paths.singbox), (104, e.dpi_paths.winws2), (os.getpid(), sys.executable)]
        killed = []

        def fake_kill(pid):
            if pid == 104:
                return False  # zapret с правами администратора — обычным способом не закрыть
            killed.append(pid)
            procs[:] = [p for p in procs if p[0] != pid]
            return True

        unload.list_processes = lambda: list(procs)
        unload.kill = fake_kill
        helper_calls = []
        e.admin.run = lambda kind, args, timeout=40.0: helper_calls.append((kind, list(args))) or {"ok": True, "killed": ["winws2.exe"]}
        stopped = []
        e.stop_dpi = lambda: stopped.append("dpi")
        e.bridge.stop = lambda: stopped.append("bridge")
        text = e.unload_processes()
        check(sorted(killed) == [101, 103] and 102 not in killed, f"закрыты только наши: {killed}")
        check(helper_calls == [("kill_own", [])], f"zapret — через помощника: {helper_calls}")
        check("xray" in text and "sing-box" in text and "winws2.exe" in text, text)
        check("dpi" in stopped and "bridge" in stopped and not e.connected, f"VPN, ускорение и мост остановлены: {stopped}")
        # ничего не зависло — помощник не нужен (лишнего окна Windows с правами нет)
        procs[:] = [(102, other)]
        helper_calls.clear()
        check("зависших не было" in e.unload_processes() and not helper_calls, "нечего выгружать")
        # помощник: только наши файлы, без параметров
        hp = admin_helper.Helper("t", {"xray": own[0], "winws2": e.dpi_paths.winws2}, 0, e.paths.data_dir)
        hp.list_processes = lambda: [(201, e.dpi_paths.winws2), (202, other), (203, own[0].upper() if sys.platform == "win32" else own[0])]
        hk = []
        hp.kill_pid = lambda pid: hk.append(pid) or True
        r = hp.run("kill_own", [])
        check(r["ok"] and sorted(hk) == [201, 203], f"помощник закрыл только наши: {hk}")
        check(hp.run("kill_own", ["x"])["error"] == "неверные параметры", "помощнику нельзя передать, что закрывать")
    finally:
        unload.list_processes, unload.kill = saved
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def _norm_in(path: str, folder: str) -> bool:
    from pult import admin_helper
    return admin_helper._inside(path, folder)


def _quic_parse_sni(chain: str) -> tuple[int, str]:
    """Собрать пакет из цепочки CPS (случайные части — нули), снять защиту заголовка, расшифровать и найти имя сайта."""
    from pult import warp
    pkt = b""
    for m in re.finditer(r"<(b|r) ([^>]+)>", chain):
        pkt += bytes.fromhex(m.group(2)[2:]) if m.group(1) == "b" else bytes(int(m.group(2)))
    dlen = pkt[5]
    dcid = pkt[6:6 + dlen]
    hdr_len = 6 + dlen + 2 + 2 + 1  # SCID 0, токен 0, длина (2 байта), номер пакета (1 байт)
    key, iv, hp = warp.quic_keys(dcid)
    mask = warp.aes128_block(hp, pkt[hdr_len - 1 + 4:hdr_len - 1 + 20])
    check(pkt[0] ^ (mask[0] & 0x0F) == 0xC0 and pkt[hdr_len - 1] ^ mask[1] == 0, "заголовок QUIC Initial")
    ct = pkt[hdr_len:-16]
    stream = b"".join(warp.aes128_block(key, iv + (2 + i).to_bytes(4, "big")) for i in range((len(ct) + 15) // 16))
    pt = bytes(a ^ b for a, b in zip(ct, stream))
    check(pt[0] == 6 and pt[1] == 0, "кадр CRYPTO")
    hl = ((pt[2] & 0x3F) << 8) | pt[3]
    hello = pt[4:4 + hl]
    check(hello[0] == 1 and int.from_bytes(hello[1:4], "big") == len(hello) - 4, "ClientHello: длина")
    i = 4 + 2 + 32
    i += 1 + hello[i]  # session id
    i += 2 + int.from_bytes(hello[i:i + 2], "big")  # шифры
    i += 1 + hello[i]  # сжатие
    total = int.from_bytes(hello[i:i + 2], "big")
    i += 2
    check(i + total == len(hello), "ClientHello: длина расширений")
    sni = ""
    while i < len(hello):
        kind, ln = int.from_bytes(hello[i:i + 2], "big"), int.from_bytes(hello[i + 2:i + 4], "big")
        if kind == 0:
            sni = hello[i + 9:i + 4 + ln].decode()
        i += 4 + ln
    check(i == len(hello), "ClientHello: расширения не выходят за край")
    return len(pkt), sni


@case("WARP: ключи и шифр по официальным тестам, обманки, регистрация, подбор обманок, починка")
def t_warp():
    from pult import admin_helper, amneziawg, warp
    # X25519 — RFC 7748 (5.2 и 6.1), AES-128 — FIPS-197, ключи QUIC — RFC 9001 (приложение A)
    check(warp.x25519(bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                      bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex()
          == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", "X25519: RFC 7748, 5.2")
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    nine = (9).to_bytes(32, "little")
    check(warp.x25519(a, nine).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "X25519: ключ Алисы")
    check(warp.x25519(a, warp.x25519(b, nine)).hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
          "X25519: общий секрет")
    priv, pub = warp.keypair()
    check(len(base64.b64decode(priv)) == 32 and warp.public_of(priv) == pub, "пара ключей")
    check(warp.aes128_block(bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff")).hex()
          == "69c4e0d86a7b0430d8cdb78070b4c55a", "AES-128: FIPS-197")
    k, iv, hp = warp.quic_keys(bytes.fromhex("8394c8f03e515708"))
    check((k.hex(), iv.hex(), hp.hex()) == ("1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c",
                                            "9f50449e04a0e810283a1e9933adedd2"), "ключи QUIC: RFC 9001")
    check(warp.aes128_block(hp, bytes.fromhex("d1b1c98dd7689fb8ec11d242b123dc9b"))[:5].hex() == "437b9aec36",
          "маска заголовка QUIC: RFC 9001")
    # пакеты-обманки: только теги формата AmneziaWG, по размеру влезают в пакет
    cps = re.compile(r"(<b 0x[0-9a-f]+>|<r \d+>|<rc \d+>|<rd \d+>)+")
    for i in range(len(warp.PRESETS)):
        p = warp.preset(i)
        check(cps.fullmatch(p["i1"]), f"набор {i}: I1 в формате CPS")
        size = sum(len(x) // 2 - 1 for x in re.findall(r"<b 0x([0-9a-f]+)>", p["i1"])) + \
            sum(int(x) for x in re.findall(r"<r[cd]? (\d+)>", p["i1"]))
        check(20 < size <= 1280 and 4 <= p["jc"] <= 8 and 0 < p["jmin"] < p["jmax"] < 1280, f"набор {i}: размеры")
    n, sni = _quic_parse_sni(warp.quic_i1("vk.com", secrets.token_bytes(8), secrets.token_bytes(32)))
    check(n == warp.QUIC_SIZE and sni == "vk.com", f"QUIC: {n} байт, сайт {sni!r}")
    # конфиг WARP
    acct = {"private_key": priv, "peer": warp.PEER_KEY, "v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1"}
    conf = warp.build_conf(acct, warp.preset(0))
    srv = links.parse_awg(links.awg_link(conf, warp.NAME))
    check(srv.name == warp.NAME and srv.engine == "awg" and not srv.note and warp.is_warp(conf), "конфиг разбирается")
    check("S1 = 0" in conf and "H4 = 4" in conf and "MTU = 1280" in conf and "::/0" in conf, "маскировка только та, что понимает Cloudflare")
    v = warp.variant(conf, warp.preset(2))
    check(warp.current_params(v)["endpoint"] == warp.PRESETS[2][0] and f"PrivateKey = {priv}" in v
          and v.count("I1 =") == 1 and v.count("Jc =") == 1, "другой набор: адрес и обманки сменились, ключ тот же")
    check(not warp.is_warp(AWG_CONF), "обычный AmneziaWG — не WARP")

    # регистрация у «Cloudflare» (имитация)
    seen: list[dict] = []
    mode = {"code": 200}

    class Api(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _do(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append({"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                         "body": json.loads(body or b"{}")})
            code = mode["code"]
            out = json.dumps({"id": "dev1", "token": "tok-SECRET-123", "account": {"warp_enabled": False},
                              "config": {"peers": [{"public_key": warp.PEER_KEY}],
                                         "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1"}}}}
                             if self.command == "POST" else {"warp_enabled": True}).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_POST = do_PATCH = _do

    api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{api.server_address[1]}"
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        got = warp.register(warp.opener_for(None), base)
        reg, patch = seen[0], seen[1]
        check(reg["method"] == "POST" and reg["path"] == f"/{warp.API_VERSION}/reg"
              and reg["headers"].get("cf-client-version") == warp.CLIENT_VERSION
              and reg["headers"].get("user-agent") == warp.USER_AGENT, f"запрос регистрации: {reg}")
        check(reg["body"]["key"] == warp.public_of(got["private_key"]) and got["private_key"] not in json.dumps(reg["body"]),
              "Cloudflare получает только открытый ключ")
        check(patch["method"] == "PATCH" and patch["path"].endswith("/reg/dev1") and patch["body"] == {"warp_enabled": True}
              and patch["headers"].get("authorization") == "Bearer tok-SECRET-123", "WARP включён на устройстве")
        check(got["v4"] == "172.16.0.2" and got["peer"] == warp.PEER_KEY and "token" not in got, "метка доступа не хранится")
        mode["code"] = 429
        try:
            warp.register(warp.opener_for(None), base)
            check(False, "429 — ошибка")
        except warp.WarpError as exc:
            check(exc.kind == "limit", f"429 → limit: {exc.kind}")
        try:
            warp.register(warp.opener_for(None), "http://127.0.0.1:9")
            check(False, "закрытый порт — ошибка")
        except warp.WarpError as exc:
            check(exc.kind == "blocked", f"нет связи → blocked: {exc.kind}")
        mode["code"] = 200

        # программа: создать WARP, включить (обманки перебираются, рабочие запоминаются для сети), починить
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.startup()
        e._warp_bases = lambda: [base]
        e._net_id = lambda cached_only=False: "net1"
        e.WARP_VERIFY_DELAYS = (0, 0)
        e.WARP_HEALTH_RECHECK = 0
        helper = admin_helper.Helper("t", {}, 0, e.paths.data_dir)
        tunnel = {"on": False, "conf": "", "calls": []}

        def fake_exec(cmd, timeout):
            tunnel["calls"].append(cmd[1])
            if cmd[1] == "/installtunnelservice":
                with open(cmd[2], encoding="utf-8") as f:
                    tunnel["conf"] = f.read()
                tunnel["on"] = True
            else:
                tunnel["on"] = False
            import subprocess
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        helper._exec = fake_exec
        helper.awg_exe = lambda: os.path.join(tmp, "AmneziaWG", "amneziawg.exe")
        e.admin.run = lambda kind, args, timeout=40.0: helper.run(kind, args)
        e.awg.client = helper.awg_exe()
        e.awg.running = lambda: tunnel["on"]
        srv = e.create_warp()
        check(srv.name == warp.NAME and e.state()["awg"]["warp"] == srv.key and e.state()["awg"]["count"] == 1, "WARP создан")
        answers = iter([False, False, False, False, True])
        e._warp_check = lambda: next(answers, True)
        e.connect(srv)
        check(e.awg_active is srv and tunnel["on"], "WARP включён")
        check(warp.current_params(tunnel["conf"])["endpoint"] == warp.PRESETS[1][0], "третий вариант обманок прошёл")
        check(e.settings["warp_nets"]["net1"]["endpoint"] == warp.PRESETS[1][0], "рабочие обманки запомнены для сети")
        check(e.awg_conf_text(srv) == tunnel["conf"], "«Скопировать конфиг» — с работающими обманками")
        e.disconnect_awg()
        check(not tunnel["on"] and not os.path.exists(e.awg.conf_path), "выключен, файл с ключом стёрт")
        calls = len(tunnel["calls"])
        e._warp_check = lambda: True
        e.connect(srv)
        check(tunnel["calls"][calls:] == ["/installtunnelservice"]
              and warp.current_params(tunnel["conf"])["endpoint"] == warp.PRESETS[1][0], "в этой сети — сразу рабочие обманки")
        # раз в минуту: WARP перестал пропускать трафик → другие обманки (запомненные пропускаются)
        answers = iter([False, False, True])
        e._warp_check = lambda: next(answers, True)
        e._warp_health()
        for _ in range(200):
            if not getattr(e, "_warp_checking", False):
                break
            time.sleep(0.05)
        wait_idle(e)
        check(e.awg_active is srv and warp.current_params(tunnel["conf"])["endpoint"] != warp.PRESETS[1][0],
              "починка: другой вариант")
        check(e.journal.recent(1)[0]["kind"] == "reconnect", f"журнал: {e.journal.recent(1)[0]}")
        e._warp_check = lambda: False
        e._warp_repair(srv)
        check(e.awg_active is None and not tunnel["on"] and any(p["key"] == "warp_dead" for p in e.problems_list()),
              "ни один вариант не прошёл — честная ошибка")
        # кнопка в окне: создаёт новый WARP вместо старого и сразу включает
        e._warp_check = lambda: True
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        check(ui.dispatch("warp_create", {}) is True, "кнопка «Создать бесплатный WARP»")
        wait_idle(e)
        own = [x for x in e.servers if x.name == warp.NAME]
        check(len(own) == 1 and own[0] is not srv and e.awg_active is own[0] and e.method() == "awg",
              f"новый WARP вместо старого и включён: {[x.name for x in own]}")
        text = "\n".join(e.logs) + json.dumps(e.journal.recent(100), ensure_ascii=False)
        check("tok-SECRET-123" not in text and priv not in text and not re.search(r"PrivateKey", text),
              "ключи и метка доступа не попадают в журналы")
        e.disconnect_awg()
    finally:
        api.shutdown()
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Xray 26 без proxySettings (1.39.3): цепочка из чужого конфига переносится в dialerProxy, WARP после VPN — через dialerProxy")
def t_no_proxy_settings():
    from pult import xray as xr
    srv = links.parse_link("vless://11111111-2222-3333-4444-555555555555@chain.example:443?security=none&type=tcp#Цепочка")
    srv.outbound["proxySettings"] = {"tag": "front"}
    srv.extra_outbounds = [{"tag": "front", "protocol": "freedom", "proxySettings": {"tag": "front2"}},
                           {"tag": "front2", "protocol": "freedom"}]
    obs = xr.tagged_outbounds(srv, "proxy")
    dumped = json.dumps(obs)
    check("proxySettings" not in dumped, "proxySettings не уходит в ядро")
    check(obs[0]["streamSettings"]["sockopt"]["dialerProxy"] == "front@proxy"
          and obs[1]["streamSettings"]["sockopt"]["dialerProxy"] == "front2@proxy", "цепочка — через dialerProxy с новыми тегами")
    ob = {"tag": "x", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "keep"}}, "proxySettings": {"tag": "y"}}
    check(xr.migrate_proxy_settings(ob)["streamSettings"]["sockopt"]["dialerProxy"] == "keep" and "proxySettings" not in ob,
          "свой dialerProxy важнее старого proxySettings")
    import ast as _ast
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "field_check.py"), encoding="utf-8").read()
    _ast.parse(src)
    check('ob["proxySettings"]' not in src and "dialerProxy" in src, "проверка на ПК не строит конфиг с proxySettings")


@case("WARP во встроенном ядре: шум вместо обманок, запасной путь «Авто», WARP после VPN, QR-код")
def t_warp_xray():
    from pult import qr, warp, warpauto
    # запись CPS AmneziaWG → байты (случайное — предсказуемое)
    seq = iter(range(10000))
    b = warp.cps_bytes("<b 0x0102ff><r 2><rc 3><rd 2><t><c><n>", lambda n: next(seq) % n, now=0x01020304)
    check(b.hex() == "0102ff" + "0001" + b"cde".hex() + b"56".hex() + "01020304" + "00000001" + "0708090a0b0c0d0e",
          f"CPS → байты: {b.hex()}")
    check(len(warp.cps_bytes("<r 4-6>")) in (4, 5, 6) and warp.cps_bytes("<b 0x>") == b"", "диапазон длины, пустой тег")
    for bad in ("<b 0x01> мусор", "<r 99999>", "<b 0xZZ>", "текст<b 0x01>", "<r 5-2>"):
        try:
            warp.cps_bytes(bad)
            check(False, f"плохая запись CPS принята: {bad}")
        except ValueError:
            pass
    priv, _ = warp.keypair()
    acct = {"private_key": priv, "peer": warp.PEER_KEY, "v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1"}
    conf = warp.build_conf(acct, warp.preset(0))
    ob = warp.xray_outbound(conf, "proxy")
    st = ob["settings"]
    noise = ob["streamSettings"]["finalmask"]["udp"][0]
    p0 = warp.current_params(conf)
    check(ob["protocol"] == "wireguard" and st["secretKey"] == priv and st["address"] == ["172.16.0.2/32", "2606:4700:110:8a36::1/128"]
          and st["peers"][0] == {"publicKey": warp.PEER_KEY, "endpoint": warp.PRESETS[0][0], "keepAlive": 25}
          and st["mtu"] == 1280 and st["noKernelTun"] is True, f"outbound WireGuard: {st}")
    items = noise["settings"]["noise"]
    check(noise["type"] == "noise" and items[0]["type"] == "hex" and len(items[0]["packet"]) == warp.QUIC_SIZE * 2
          and len(items) == 1 + p0["jc"] and all(x["rand"] == f"{p0['jmin']}-{p0['jmax']}" for x in items[1:])
          and all("rand" not in x or "packet" not in x for x in items), f"шум: пакет-обманка I1, затем Jc мусорных: {items[1:]}")
    _, sni = _quic_parse_sni("<b 0x" + items[0]["packet"] + ">")
    check(sni == "yandex.ru", f"пакет-обманка — настоящее начало QUIC к yandex.ru: {sni}")
    check("streamSettings" not in warp.xray_outbound(conf, "warp", noise=False), "без шума (через VPN) — без Finalmask")
    old = xray.proxy_outbounds(links.Server(name="w", protocol="wireguard", outbound=ob), "proxy", False, "26.2.6")[0]
    check("finalmask" not in (old.get("streamSettings") or {}), "старое ядро: без шума (иначе не запустится)")
    # QR-код для телефона: длинный пакет-обманка QUIC заменяется коротким из инструкции Amnezia
    sc = warp.share_conf(conf)
    check(len(sc.encode()) < 1000 and f"PrivateKey = {priv}" in sc and warp.DNS_YANDEX_I1 in sc
          and warp.current_params(sc)["endpoint"] == warp.PRESETS[0][0], "конфиг для QR: короткий, ключи те же")
    short = warp.build_conf(acct, warp.preset(2))
    check(warp.share_conf(short) == short, "короткий конфиг — без изменений")

    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_probe, old_check_all = tester.probe_data, engmod.services.check_all
    try:
        e = make_engine(tmp)
        e.settings.update(autopilot=True, warp_fallback=True)
        e._monitor_tick = lambda tick: None
        e.may_switch = lambda reason="": ""
        e.startup()
        e.xray_ver = "26.10.31"  # шум Finalmask — с 26.3.27
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers("\n".join([
            f"vless://61111111-1111-4111-8111-111111111111@deadone.example:443{q}#One",
            f"vless://62222222-2222-4222-8222-222222222222@deadtwo.example:443{q}#Two",
            links.awg_link(conf, warp.NAME)]))
        wait_idle(e)
        by = {x.name: x for x in e.servers}
        check(e.own_warp() is by[warp.NAME] and e.state()["warp"]["own"], "свой WARP найден")
        e._net_id = lambda cached_only=False: "net1"
        probes = []

        def fake_probe(paths, servers, stop_event=None, exe=None, mask=None):
            out = []
            for s in servers:
                ep = (s.outbound.get("settings", {}).get("peers") or [{}])[0].get("endpoint", "")
                probes.append(ep or s.name)
                out.append({"ok": ep == warp.PRESETS[2][0], "bytes": 0, "ms": 1, "error": ""})
            return out

        tester.probe_data = fake_probe
        e.connect(by["One"])
        HEALTH_PORT["port"] = e.ports["health"]
        DEAD.update({"deadone.example", "deadtwo.example"})
        engmod.services.check_all = lambda paths, svcs=None, on_result=None, stop_event=None: {}
        e.failover("сервер перестал отвечать")
        check(e.connected and e.current.key == warpauto.WARP_KEY and e.is_warp_fallback(),
              f"серверы не работают → запасной WARP: {e.current.name if e.current else None}")
        wp = [x for x in probes if x.count(".") == 3 and ":" in x]
        check(wp[-1] == warp.PRESETS[2][0] and len(wp) >= 2, f"обманки перебирались до рабочих: {wp}")
        check(e.settings["warp_nets"]["net1"]["endpoint"] == warp.PRESETS[2][0], "рабочие обманки запомнены для сети")
        names = [p["key"] for p in e.problems_list()]
        check("warp_fallback" in names and "no_working" not in names, f"в окне — «пока через WARP»: {names}")
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        main = next(o for o in cfg["outbounds"] if o["tag"] == "proxy")
        check(main["protocol"] == "wireguard" and main["streamSettings"]["finalmask"]["udp"][0]["type"] == "noise"
              and main["settings"]["peers"][0]["endpoint"] == warp.PRESETS[2][0], "ядро: WireGuard с шумом")
        check(cfg.get("dns", {}).get("tag") == "dns-internal", "адреса сайтов ищет встроенный DNS ядра, а не DNS провайдера")
        check(e.settings.get("last_server_key") != warpauto.WARP_KEY, "запасной WARP не становится «последним сервером»")
        check(e.state()["warp"]["fallback"] and e.state()["current"]["protocol"] == "WARP", "окно видит запасной WARP")
        # раз в 5–30 минут: ожил сервер — программа сама уходит с WARP
        e.may_apply = lambda: True
        e._warp_revive_tick()
        wait_idle(e)
        check(e.is_warp_fallback(), "серверы всё ещё мёртвые — остаёмся на WARP")
        DEAD.discard("deadtwo.example")
        e._warp_revive_at = 0
        e._warp_revive_tick()
        wait_idle(e)
        check(e.current.key == by["Two"].key and not e.warp_since and "warp_fallback" not in
              [p["key"] for p in e.problems_list()], f"сервер ожил — вернулись: {e.current.name}")
        # «WARP после VPN»: сервис и сайт → WARP поверх основного VPN
        e.set_service_route("ChatGPT", "warp")
        e.route_site("chatgpt-test.example", "warp")
        plan = e._route_plan(e.current, e.proc.exe)
        wr = [r for r in plan if r.get("tag") == "warp"]
        check(len(wr) == 2 and all(r["warp"]["protocol"] == "wireguard" and r["block_udp"] == "443" for r in wr),
              f"маршруты WARP: {[r.get('tag') for r in plan]}")
        wob = wr[0]["warp"]
        check(wob["streamSettings"] == {"sockopt": {"dialerProxy": "proxy"}}
              and wob["settings"]["peers"][0]["endpoint"] == warp.PRESETS[2][0], "WARP идёт через VPN (без шума)")
        e.reconnect()
        wait_idle(e)
        with open(e.paths.run_config, encoding="utf-8") as f:
            cfg = json.load(f)
        tags = [o["tag"] for o in cfg["outbounds"]]
        check(tags.count("warp") == 1 and cfg.get("dns"), f"в ядре один WARP и встроенный DNS: {tags}")
        rules = cfg["routing"]["rules"]
        check(any(r.get("outboundTag") == "warp" and "domain:chatgpt-test.example" in (r.get("domain") or []) for r in rules)
              and any(r.get("outboundTag") == "block" and r.get("network") == "udp" and r.get("port") == "443"
                      and "domain:chatgpt-test.example" in (r.get("domain") or []) for r in rules), "правила: сайт → WARP, QUIC — TCP")
        rs = e.routes_state()
        check(json.dumps(rs, ensure_ascii=False).count('"warp"') >= 1, "окно видит выбор «через VPN и WARP»")
        # на запасном WARP маршрут «WARP после VPN» — просто через основной (он и есть WARP)
        check(e._route_target({"via": "warp"}, warpauto.WarpServer(name="W", protocol="wireguard"), "", None)[0] == "proxy",
              "на запасном WARP — через основной")
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        ui.dispatch("warp_route", {"name": "Claude"})
        wait_idle(e)
        check((e.settings["routes"].get("svc:Claude") or {}).get("via") == "warp", "кнопка в окне: Claude → WARP после VPN")
        # QR-код для другого устройства
        items = {x["id"]: x for x in e.share_items()}
        check("warp" in items and items["warp"]["kind"] == "warp", f"WARP в списке «Поделиться»: {list(items)}")
        text = e.share_text("warp")
        check(f"PrivateKey = {priv}" in text and warp.current_params(text)["endpoint"] == warp.PRESETS[2][0]
              and len(text.encode()) < 1800, "QR: конфиг с обманками, которые работают в этой сети")
        qr.make(text)
        # 1.26.1: нажали «WARP» в списке, а программы AmneziaWG нет — WARP во встроенном ядре, а не ошибка «скачай AmneziaWG»
        e.disconnect()
        e.awg.client = ""
        e.awg.refresh = lambda: ""
        ui.dispatch("connect", {"key": by[warp.NAME].key})
        wait_idle(e)
        check(e.connected and e.current is not None and e.current.key == warpauto.WARP_KEY and e.method() == "awg"
              and not any(it["kind"] == "fail" for it in e.journal.recent(3)),
              f"WARP без программы AmneziaWG — во встроенном ядре: {e.current.name if e.current else None}, {e.journal.recent(2)}")
        # «Автонастройка» после этого: не «Не удалось выбрать сервер», а способ «Авто» и обычный сервер
        e.update_geo = lambda *a, **k: None
        e.auto_setup()
        check(e.method() == "auto" and e.settings["engine_pick"] == "auto" and e.connected
              and e.current.key == by["Two"].key, f"Автонастройка после WARP: {e.method()}, {e.current.name if e.current else None}")
        # своего WARP нет — маршрут не выбрать без создания; запасной путь выключен — честное «ничего не работает»
        e.settings["routes"].pop("svc:ChatGPT")
        e.settings["manual_links"] = [x for x in e.settings["manual_links"] if not x.startswith("awg://")]
        e._rebuild_servers()
        try:
            e.set_service_route("ChatGPT", "warp")
            check(False, "без своего WARP маршрут не ставится")
        except RuntimeError:
            pass
        check(e._route_target({"via": "warp"}, e.current, "", None)[0] == "proxy", "WARP удалён — маршрут через VPN")
        e.settings["warp_fallback"] = False
        DEAD.add("deadtwo.example")
        e.failover("сервер перестал отвечать")
        check(not e.is_warp_fallback() and "no_working" in [p["key"] for p in e.problems_list()],
              "запасной WARP выключен — без него")
        text = "\n".join(e.logs) + json.dumps(e.journal.recent(100), ensure_ascii=False)
        check(priv not in text and "PrivateKey" not in text, "ключ WARP не попадает в журналы")
    finally:
        tester.probe_data, engmod.services.check_all = old_probe, old_check_all
        DEAD.clear()
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Семья, шаг 2: посылки сами через сеть торрентов — bencode, ed25519 (RFC 8032, BEP 44), ящики, части, «доставлена»")
def t_family_dht():
    from pult import dht, family
    # bencode — строгий
    v = {"a": [1, b"x", {"b": -3}], "z": b"", "m": "ж"}
    check(dht.bdecode(dht.bencode(v)) == {b"a": [1, b"x", {b"b": -3}], b"z": b"", b"m": "ж".encode()}, "bencode туда и обратно")
    check(dht.bencode({"b": 1, "a": 2}) == b"d1:ai2e1:bi1ee", "ключи словаря по порядку")
    for bad in (b"i01e", b"i-0e", b"5:abc", b"d1:ai1e", b"i1ex", b"l" * 40 + b"e" * 40, b"di1ei2ee"):
        try:
            dht.bdecode(bad)
            check(False, f"bencode принят: {bad[:20]}")
        except ValueError:
            pass
    # ed25519 — RFC 8032 (7.1, тесты 1 и 2)
    for sk, pk, msg, sig in (
            ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
             "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
             "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")):
        ex = dht.ed_expand(bytes.fromhex(sk))
        check(dht.ed_public(ex).hex() == pk and dht.ed_sign(ex, bytes.fromhex(msg)).hex() == sig, "ed25519: RFC 8032")
        check(dht.ed_verify(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig))
              and not dht.ed_verify(bytes.fromhex(pk), b"x" + bytes.fromhex(msg), bytes.fromhex(sig)), "ed25519: проверка подписи")
    # BEP 44: что подписывается, подписи и адреса записей (тестовые значения из BEP 44)
    pk = bytes.fromhex("77ff84905a91936367c01360803104f92432fcd904a43511876df5cdf3e7e548")
    priv = bytes.fromhex("e06d3183d14159228433ed599221b80bd0a5ce8352e4bdf0262f76786ef1c74d"
                         "b7e7a9fea2c0eb269d61e3b38e450a22e754941ac78479d6c54e1faf6037881d")
    hw = dht.bencode(b"Hello World!")
    check(dht.sign_buf(b"foobar", 1, hw) == b"4:salt6:foobar3:seqi1e1:v12:Hello World!", "BEP 44: буфер подписи с солью")
    check(dht.ed_sign(priv, dht.sign_buf(b"", 1, hw)).hex() == "305ac8aeb6c9c151fa120f120ea2cfb923564e11552d06a5d856091e5e853cff"
          "1260d3f39e4999684aa92eb73ffd136e6f4f3ecbfda0ce53a1608ecd7ae21f01", "BEP 44: подпись (тест 1)")
    check(dht.ed_sign(priv, dht.sign_buf(b"foobar", 1, hw)).hex() == "6834284b6b24c3204eb2fea824d82f88883a3d95e8b4a21b8c0ded553d17d17d"
          "df9a8a7104b1258f30bed3787e6cb896fca78c58f8e03b5f18f14951a87d9a08", "BEP 44: подпись с солью (тест 2)")
    check(dht.target(pk).hex() == "4a533d47ec9c7d95b1ad75f576cffc641853b750"
          and dht.target(pk, b"foobar").hex() == "411eba73b6f087ca51a3795d9c8c938d365e32c1", "BEP 44: адреса записей")
    # маленькая сеть на этом компьютере: поиск в несколько шагов, запись, чтение, подделка, старый номер
    old_local = dht._LOCAL_OK
    dht._LOCAL_OK = True
    nodes = [dht.LocalNode() for _ in range(24)]
    t1, t2 = tempfile.mkdtemp(prefix="pult-selftest-"), tempfile.mkdtemp(prefix="pult-selftest-")
    h = d = None
    try:
        for i, n in enumerate(nodes):
            n.peers = [(m.nid, m.addr) for m in nodes[i + 1:] + nodes[:i]][:10]
        boot = [nodes[0].addr]
        keys = dht.Keys(secrets.token_bytes(32))
        cl = lambda: dht.Client(boot, timeout=4)  # noqa: E731
        check(cl().put(keys.item(b"t", 2, b"two")) >= 6, "запись легла на ближайшие узлы")
        check(cl().get(keys.public, b"t") == (2, b"two"), "запись читается")
        try:
            cl().put(keys.item(b"t", 1, b"one"))
            check(False, "старая запись поверх новой")
        except dht.DhtError:
            pass
        other = dht.Keys(secrets.token_bytes(32))
        forged = other.item(b"t", 9, b"evil")
        forged["k"] = keys.public  # чужая подпись под нашим ключом
        check(cl().put(forged) == 0 and cl().get(keys.public, b"t") == (2, b"two"), "подделку узлы не принимают")
        check(dht.check_item(keys.public, b"t", {b"k": keys.public, b"seq": 9, b"v": b"evil", b"sig": forged["sig"]}) is None,
              "подделку не принимает и программа")
        try:
            keys.item(b"t", 3, b"x" * 1000)
            check(False, "запись больше 1000 байт")
        except dht.DhtError:
            pass
        # посылка на 3 части
        raw = secrets.token_bytes(2500)
        fk = family.dht_keys(secrets.token_bytes(32))
        items = family.dht_items(fk, family.TO_HELPER, 7, raw)
        for it in items:
            cl().put(it)
        check(len(items) == 3 and family.dht_fetch(cl, fk, family.TO_HELPER, 6) == raw, "посылка из трёх частей собирается")
        check(family.dht_fetch(cl, fk, family.TO_HELPER, 7) is None, "уже полученная — не скачивается снова")
        # две программы: приглашение → ответ сам; посылка → «Установить?» сама; итог — «доставлена»
        h, d = make_engine(t1), make_engine(t2)
        for x in (h, d):
            x._monitor_tick = lambda tick: None
            x._fam_dht_loop_on = False
            x._fam_dht_boot = boot
            x.startup()
        h.family_set_me("Сын")
        inv = h.family_invite("Мама — компьютер")
        pair = inv["pair"]
        d.family_accept(inv["text"], "ask")
        d.family_dht_tick()
        check(d.state()["family"]["helpers"][0]["mail"]["state"] == "online", "ответ мамы лёг в сеть")
        check(h.family_dht_tick() == 1 and h.state()["family"]["devices"][0]["snap"], "сын увидел мамину программу без мессенджера")
        h.family_send(pair, [{"op": "set", "values": {"dns_encrypted": True}}])
        h.family_dht_tick()
        st = h.state()["family"]
        check(st["devices"][0]["mail"]["state"] == "online" and st["dht"]["on"] and st["dht"]["ok_at"], f"посылка в сети: {st['dht']}")
        d.family_dht_now()
        check(d.family_dht_tick() == 1 and d.state()["family"]["helpers"][0]["pending"], "у мамы — «Установить?»")
        check(any("прислал(а) настройки" in (m or "") for m in MESSAGES), "мама видит сообщение")
        d.family_apply(pair)
        wait_idle(d)
        d.family_dht_tick()
        h.family_dht_now()
        h.family_dht_tick()
        dev = h.state()["family"]["devices"][0]
        check(dev["sent"][-1]["state"] == "applied" and dev["mail"]["state"] == "delivered", f"у сына — «установлено», «доставлена»: {dev['mail']}")
        puts = sum(n.puts for n in nodes)
        h.family_dht_tick()
        check(sum(n.puts for n in nodes) == puts, "доставленную посылку больше в сеть не кладём")
        h.family_set_dht(False)
        check(h.family_dht_tick() == 0 and not h.state()["family"]["dht"]["on"], "доставку можно выключить")
        text = "\n".join(h.logs + d.logs)
        check(family.PACKET not in text and inv["text"] not in text and "пришла сама" in text, "посылки и секреты не попадают в журнал")
    finally:
        dht._LOCAL_OK = old_local
        for n in nodes:
            n.close()
        for x in (h, d):
            if x:
                x.shutdown()
        shutil.rmtree(t1, ignore_errors=True)
        shutil.rmtree(t2, ignore_errors=True)


@case("Семья: приглашение, «Разрешить», посылки с изменениями, «Установить?», ответ со снимком, защита")
def t_family():
    from pult import family
    t1, t2 = tempfile.mkdtemp(prefix="pult-selftest-"), tempfile.mkdtemp(prefix="pult-selftest-")
    h = d = None
    try:
        h, d = make_engine(t1), make_engine(t2)
        for x in (h, d):
            x._monitor_tick = lambda tick: None
            x.startup()
        d.add_servers("vless://79999999-9999-4999-8999-999999999991@fast.example:443?security=reality&pbk=K&sni=a.com&type=tcp#Мамин")
        wait_idle(d)
        # шифр и формат: подделка, чужой секрет, повтор
        sec = secrets.token_bytes(32)
        pkt = family.seal(sec, family.TO_DEVICE, 5, {"t": "cmd", "ops": [{"op": "reconnect"}], "exp": 9e9, "at": 1})
        pair, direction, seq, raw = family.peek("Мама, открой: " + pkt + " спасибо")
        check(pair == family.pair_id(sec) and direction == 0 and seq == 5, "посылка находится внутри текста")
        check(family.open_packet(sec, raw)["ops"][0]["op"] == "reconnect", "расшифровка")
        bad = bytearray(raw)
        bad[40] ^= 1
        for tamper, what in ((bytes(bad), "испорченная"), (raw, "чужой секрет")):
            try:
                family.open_packet(sec if what == "испорченная" else secrets.token_bytes(32), tamper)
                check(False, f"{what} посылка принята")
            except family.FamilyError as exc:
                check("подписи" in str(exc), str(exc))
        for ops, what in (([{"op": "rm -rf"}], "неизвестное изменение"), ([{"op": "set", "values": {"kill_switch": True}}], "настройка вне списка"),
                          ([{"op": "sub_add", "url": "file:///etc/passwd"}], "не https"), ([], "пусто")):
            try:
                family.check_ops(ops)
                check(False, f"принято: {what}")
            except family.FamilyError:
                pass
        # приглашение → «Разрешить» → ответ со снимком
        try:
            h.family_invite("Мама — телефон")
            check(False, "без имени помощника приглашение не делается")
        except family.FamilyError:
            pass
        h.family_set_me("Сын")
        inv = h.family_invite("Мама — компьютер")
        pair = inv["pair"]
        got = d.family_receive("Привет! " + inv["text"])
        check(got["kind"] == "invite" and got["helper"] == "Сын" and got["device"] == "Мама — компьютер", f"приглашение: {got}")
        try:
            h.family_receive(inv["text"])
            check(False, "своё приглашение не принимается")
        except family.FamilyError:
            pass
        acc = d.family_accept(inv["text"], "ask")
        st = d.state()["family"]
        check(st["helpers"][0]["name"] == "Сын" and st["helpers"][0]["mode"] == "ask" and "secret" not in json.dumps(st),
              "у мамы: помощник «Сын», режим «спрашивать», секретов в окне нет")
        rep = h.family_receive(acc["reply"])
        dev = h.state()["family"]["devices"][0]
        check(rep["kind"] == "report" and dev["snap"]["app"] == "pc" and dev["snap"]["manual"][0]["name"] == "Мамин"
              and not dev["invite"], f"снимок маминой программы: {dev['snap']}")
        # посылка: подписка, удаление сервера, способ, функции
        sub = f"http://127.0.0.1:{WEB}/sub"
        ops = [{"op": "sub_add", "url": sub, "name": "Новая"}, {"op": "server_remove", "id": dev["snap"]["manual"][0]["id"]},
               {"op": "method", "method": "server"}, {"op": "set", "values": {"dns_encrypted": True}}]
        text = h.family_send(pair, ops)
        check(sub not in text and "Новая" not in text, "в посылке ничего не видно открытым текстом")
        got = d.family_receive(text)
        check(got["kind"] == "packet" and got["from"] == "Сын" and not got["auto"] and len(got["summary"]) == 4
              and d.state()["family"]["helpers"][0]["pending"], f"«Установить?»: {got}")
        check(d.family_receive(text)["kind"] == "old", "повтор той же посылки не применяется дважды")
        d.family_apply(pair)
        wait_idle(d)
        check(any(m["url"] == sub for m in d.settings["subscriptions"]) and not any(x.name == "Мамин" for x in d.servers)
              and d.method() == "server" and d.settings["dns_encrypted"], "изменения применились")
        reply = d.state()["family"]["helpers"][0]["reply"]
        h.family_receive(reply)
        dev = h.state()["family"]["devices"][0]
        check(dev["sent"][-1]["state"] == "applied" and any(x["url"] == sub for x in dev["snap"]["subs"])
              and dev["snap"]["method"] == "server", f"у сына: установлено, снимок свежий: {dev['sent'][-1]}")
        # «применять сразу»; отказ; срок
        d.family_set_mode(pair, "auto")
        got = d.family_receive(h.family_send(pair, [{"op": "set", "values": {"dns_encrypted": False}}]))
        check(got["auto"], "режим «применять сразу»")
        wait_idle(d)
        check(not d.settings["dns_encrypted"], "применилось само")
        d.family_set_mode(pair, "ask")
        d.family_receive(h.family_send(pair, [{"op": "reconnect"}]))
        h.family_receive(d.family_decline(pair))
        check(h.state()["family"]["devices"][0]["sent"][-1]["state"] == "declined", "мама отказалась — сын это видит")
        ent = h._fam_find(pair)[1]
        ent["seq_out"] += 1
        old = family.seal(family.unb64u(ent["secret"]), family.TO_DEVICE, ent["seq_out"],
                          {"t": "cmd", "at": 1, "exp": int(time.time()) - 1, "ops": [{"op": "reconnect"}]})
        try:
            d.family_receive(old)
            check(False, "устаревшая посылка принята")
        except family.FamilyError as exc:
            check("устарела" in str(exc), str(exc))
        try:
            h.family_receive(h.family_send(pair, [{"op": "reconnect"}]))
            check(False, "посылка для мамы на компьютере сына")
        except family.FamilyError:
            pass
        # секреты не в журналах и не в отчёте; убрать из семьи
        logs = "\n".join(h.logs + d.logs)
        check("vedomyj-family://" not in logs and sub not in logs and ent["secret"] not in logs, "журналы чистые")
        from pult import diagnostics
        check(ent["secret"] in diagnostics.secrets_of(h), "секрет пары скрывается в отчётах")
        d.family_remove(pair)
        check(not d.state()["family"]["helpers"], "мама отключила помощника")
        try:
            d.family_receive(h.family_send(pair, [{"op": "reconnect"}]))
            check(False, "после отключения посылки не принимаются")
        except family.FamilyError:
            pass
        # через окно: действия «Семьи»
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = h
        r = ui.dispatch("family_invite", {"device": "Папа — телефон"})
        check(r["text"].startswith(family.INVITE) and r["svg"].startswith("<svg"), "приглашение и QR из окна")
    finally:
        for x in (h, d):
            if x:
                x.shutdown()
        shutil.rmtree(t1, ignore_errors=True)
        shutil.rmtree(t2, ignore_errors=True)



@case("Защита: предохранители, автооткат, безопасный запуск, сбор ошибок, запасные пути памяти сети")
def t_protect():
    from pult import protect as prot
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = e2 = None
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.startup()
        q = "?security=reality&pbk=K&sni=a.com&type=tcp"
        e.add_servers("\n".join([f"vless://61111111-1111-4111-8111-11111111111{i}@good{i}.example:443{q}#P{i}" for i in range(3)]))
        wait_idle(e)
        a, b, c = e.servers[:3]
        # --- предохранители ---
        kind = "маскировка"
        check(e.fuse_ok(kind), "сначала способ можно пробовать")
        e.fuse_result(kind, False)
        check(e.fuse_ok(kind), "одна неудача — ещё не пауза")
        e.fuse_result(kind, False)
        check(not e.fuse_ok(kind) and e.fuses_state() and e.fuses_state()[0]["kind"] == kind
              and 500 < e.fuses_state()[0]["left"] <= 600, f"две неудачи — пауза 10 минут: {e.fuses_state()}")
        check(any("Предохранитель: «маскировка»" in x for x in e.logs_view()), "в журнале — почему пауза")
        e.settings["fuses_enabled"] = False
        check(e.fuse_ok(kind), "предохранители выключены — способ пробуется")
        e.settings["fuses_enabled"] = True
        rec = e._fuses()[e._fuse_key(kind)]
        rec["until"] = time.time() - 1  # пауза прошла
        e.fuse_result(kind, False)
        e.fuse_result(kind, False)
        check(3000 < e.fuses_state()[0]["left"] <= 3600, f"вторая пауза — час: {e.fuses_state()}")
        e.fuse_result(kind, True)
        check(e.fuse_ok(kind) and not e.fuses_state(), "способ помог — предохранитель сброшен")
        # в лестнице: способ на паузе пропускается; если не помогло ничего — неудачи не считаются
        e._ladder_kinds = {"отпечаток safari": False, "отпечаток firefox": True}
        e._ladder_fuses()
        e._ladder_kinds = {"отпечаток safari": False}
        e._ladder_fuses()
        check(not e.fuse_ok("отпечаток safari") and e.fuse_ok("отпечаток firefox"), "не помогший способ — на паузе")
        e.fuses_clear()
        check(not e.fuses_state(), "«Сбросить» — все способы снова пробуются")
        # --- память сети: прежний путь становится запасным, старое забывается ---
        nid = e._net_id()
        e._remember_way(a)
        e._remember_way(b)
        way = e.settings["net_ways"][nid]
        check(way["server"] == b.key and [x["server"] for x in way.get("alt", [])] == [a.key], f"запасной путь: {way}")
        e._remember_way(c)
        way = e.settings["net_ways"][nid]
        check([x["server"] for x in way["alt"]] == [b.key, a.key], f"два запасных: {way}")
        e._remember_way(c)
        check(len(e.settings["net_ways"][nid]["alt"]) == 2, "тот же путь не дублируется")
        tried = []
        real_connect = e.connect

        def fake_connect(srv):
            tried.append(srv.key)
            if srv.key != a.key:
                raise RuntimeError("connection refused")
            real_connect(srv)
        e.connect = fake_connect
        e._net_cache = (e._network_key(), time.time())
        e.connect_start(c)
        check(tried[:3] == [c.key, b.key, a.key] and e.current.key == a.key,
              f"основной путь не подключился — запасные из памяти по порядку: {tried}")
        e.connect = real_connect
        e.settings["net_ways"][nid]["at"] = time.time() - 31 * 86400
        check(e._net_way() is None, "память старше 30 дней не используется")
        # --- автооткат ---
        e.connect(a)
        e.settings["dns_encrypted"] = False
        now = [1000.0]
        e._mono = lambda: now[0]
        e._rx_at = now[0] - 5  # данные идут — VPN работает
        e._ping_failures = 0
        before = {"dns_encrypted": False}
        e.settings["dns_encrypted"] = True
        e.guard_change(before, prot.change_label(before))
        check(e._guard and e._guard["label"] == "шифрование DNS", f"изменение под присмотром: {e._guard}")
        e._guard_tick()
        check(e._guard, "раньше 40 с ничего не решается")
        now[0] += 50
        e._rx_at = now[0] - 3  # данные идут и после изменения — прижилось
        e._guard_tick()
        check(not e._guard and e.settings["dns_encrypted"] is True, "данные идут — изменение остаётся")
        # данные перестали идти после изменения — вернуть как было
        e.guard_change(before, "шифрование DNS")
        now[0] += 50
        e._rx_at = now[0] - 400
        e._ping_failures = 2
        real_data_ok = e._data_ok
        e._data_ok = lambda: {"ok": False, "error": "нет данных"}
        e._guard_tick()
        for _ in range(50):
            if not e._guard_checking:
                break
            time.sleep(0.05)
        wait_idle(e)
        check(e.settings["dns_encrypted"] is False, "после изменения связь пропала — вернул как было")
        check(any("Автооткат" in x for x in e.logs_view()), "в журнале — автооткат и почему")
        e._data_ok = real_data_ok
        # VPN не работал до изменения — защищать нечего
        e._rx_at = now[0] - 400
        e._ping_failures = 3
        e.guard_change({"dns_encrypted": True}, "x")
        check(not e._guard, "VPN не работал — автооткат не включается")
        del e._mono
        # --- через окно: профессиональные настройки ---
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        st = ui.dispatch("pro_set", {"values": {"fuses_enabled": False, "not_a_key": True, "safe_start": "да"}})
        check(st["keys"]["fuses_enabled"] is False and "not_a_key" not in e.settings and e.settings["safe_start"] is True,
              "переключаются только свои ключи и только да/нет")
        e.settings["autopilot"] = False
        changed = ui.dispatch("pro_reset", {})
        check("fuses_enabled" in changed and "autopilot" in changed and e.settings["fuses_enabled"] is True
              and e.settings["autopilot"] is True, f"«Вернуть как было»: {changed}")
        wait_idle(e)
        # --- сбор ошибок ---
        secret = f"http://127.0.0.1:{WEB}/sub?token=SECRETTOKEN123"
        e.settings["subscriptions"].append({"id": "x1", "name": "Моя", "url": secret})
        ui.dispatch("collect_start", {"hours": 500})
        cs = e.collect_state()
        check(cs["on"] and 71 * 3600 < cs["left"] <= 72 * 3600, f"сбор включён, не больше 72 часов: {cs}")
        e.log(f"Xray: {secret} failed")
        e.problem("test_problem", "Test problem 42", "details " + secret)
        e._collect_snapshot()
        path = e.collect_stop()
        check(path and os.path.isfile(path), "отчёт сохранён")
        with open(path, encoding="utf-8") as f:
            rep = f.read()
        check("Test problem 42" in rep and "failed" in rep and "Состояние каждые 5 минут" in rep,
              "в отчёте — проблемы, журнал и состояние")
        check("SECRETTOKEN123" not in rep and secret not in rep, "ссылки и ключи в отчёт не попадают")
        check(not e.collect_state()["on"] and e.collect_state()["report_ok"], "сбор выключился, отчёт виден в окне")
        check(not os.path.exists(e._collect_path()), "черновик сбора удалён")
        # время вышло — отчёт появляется сам
        e.collect_start(1)
        e.settings["collect_until"] = time.time() - 1
        e.collect_tick(10)
        for _ in range(60):
            if not e.settings.get("collect_until"):
                break
            time.sleep(0.05)
        check(not e.settings.get("collect_until") and e.collect_state()["report_ok"], "время вышло — отчёт готов сам")
        txt = ui.dispatch("collect_text", {})
        check(txt.startswith("Enigma") and "SECRETTOKEN123" not in txt, "текст отчёта для «Скопировать»")
        e.settings["subscriptions"] = [m for m in e.settings["subscriptions"] if m["id"] != "x1"]
        # --- безопасный запуск ---
        e.shutdown()
        with open(os.path.join(e.paths.data_dir, "start.json"), encoding="utf-8") as f:
            info = json.load(f)
        check(info["running"] is False and info["fails"] == 0, f"обычное закрытие записано: {info}")
        with open(os.path.join(e.paths.data_dir, "start.json"), "w", encoding="utf-8") as f:
            json.dump({"running": True, "fails": 1}, f)  # прошлый запуск упал, и позапрошлый тоже
        e.settings["auto_routes"] = True
        e.save()
        e = None
        e2 = make_engine(tmp)
        e2._monitor_tick = lambda tick: None
        e2.startup()
        check(e2.safe_mode and e2.settings.get("auto_routes") is False and e2.settings["auto_routes"] is False,
              "безопасный запуск: необязательная автоматика выключена")
        check(any(p["key"] == "safe_mode" for p in e2.problems_list()), "и человек об этом знает")
        e2.save()
        with open(os.path.join(tmp, "data", "settings.json"), encoding="utf-8") as f:
            saved = json.load(f)
        check(saved.get("auto_routes") is True, "на диске настройка не меняется")
        e2.safe_start_ok()
        with open(os.path.join(e2.paths.data_dir, "start.json"), encoding="utf-8") as f:
            check(json.load(f)["fails"] == 0, "проработала 90 с — счётчик падений обнулён")
    finally:
        for x in (e, e2):
            if x:
                x.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("«Не работает» и «Белые списки»: проверка всеми путями, «работает полностью», «Отменить», приоритет белым спискам")
def t_notworking():
    from pult import notworking as nwmod
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_check, old_stall, old_probe = services.check_url, services.stall_test, services.whitelist_probe
    try:
        engmod.services.whitelist_probe = lambda port=None: "open"
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.settings["auto_routes"] = False
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        e.add_servers("vless://44444444-4444-4444-4444-444444444444@slow-wl.example:443?security=reality&pbk=K&sni=ya.ru"
                      "&type=tcp#Whitelist%20LTE")
        e.test_all()
        wl = next(s for s in e.servers if s.endpoint.startswith("slow-wl"))
        e.set_method("auto")
        e.connect(e.best())
        check(e.current.key != wl.key, "без галочки сервер для белых списков не первый")
        # --- галочка «Белые списки» ---
        ui = UIServer(os.path.join(APP_DIR, "ui"), "tok")
        ui.engine = e
        ui.dispatch("wl_set", {"on": True})
        wait_idle(e)
        check(e.settings["wl_priority"] and e.best().key == wl.key and e.current.key == wl.key,
              f"галочка — сначала серверы для белых списков: {e.current.name}")
        st = e.state()["wl"]
        check(st["on"] and st["manual"] and st["servers"] >= 1, f"окно видит галочку: {st}")
        ui.dispatch("wl_set", {"on": False})
        wait_idle(e)
        check(not e.settings["wl_priority"] and e.current.key != wl.key, "галочку сняли — обычный лучший сервер")
        # списки замечены сами: галочка включается сама; сняли вручную — в этой сети сама не включается
        e.whitelist_mode = True
        check(e.wl_first() and e.state()["wl"]["auto"], "белые списки замечены — приоритет включился сам")
        e.wl_set(False)
        check(not e.wl_first() and e.state()["wl"]["muted"], "сняли вручную — в этой сети не включается")
        e.settings["wl_muted"] = "другая сеть"
        check(e.wl_first(), "в другой сети снова включается сама")
        e.whitelist_mode = False
        e.settings["wl_muted"] = ""
        wait_idle(e)
        # --- «Не работает»: сервис ---
        health, http, direct = e.ports["health"], e.ports["http"], e._direct_http()
        where = lambda port: "direct" if port == direct else "vpn" if port == health else "cur" if port == http else "other"  # noqa: E731
        plan = {}

        def fake_check(url, port, region_sensitive, timeout=10.0):
            host = urllib.parse.urlsplit(url).hostname or ""
            st = plan.get((host, where(port)), plan.get((host, "*"), services.OK))
            return {"state": st, "detail": "" if st == services.OK else "соединение сброшено", "ms": 50}

        def fake_stall(host, proxy_port=None, **kw):
            how = where(proxy_port)
            if plan.get(("stall:" + host, how)) or plan.get(("stall:" + host, "*")):
                return {"state": services.STALL_STALL, "bytes": 16000, "detail": "соединение замирает после 15 КБ", "ms": 4000}
            return {"state": services.STALL_OK, "bytes": 70000, "detail": "68 КБ за 300 мс", "ms": 300}
        services.check_url, services.stall_test = fake_check, fake_stall
        routes_before = json.dumps(e.settings.get("routes"), sort_keys=True)
        # YouTube как сейчас (напрямую по правилам) режется после 16 КБ, через VPN — работает
        plan.update({("stall:www.youtube.com", "cur"): True, ("stall:www.youtube.com", "direct"): True})
        r = ui.dispatch("nw_fix", {"kind": "service", "value": "youtube"})
        wait_idle(e)
        last = e.nw_state()["last"]
        check(last and last["route"] == "proxy" and last["changed"] and last["can_undo"]
              and "теперь через VPN" in last["verdict"], f"YouTube режется — теперь через VPN: {last}")
        check(e.settings["routes"].get("svc:YouTube") or "youtube.com" in e.settings.get("proxy_list", ""),
              "маршрут сервиса записан")
        check(any("режется" in x or "замирает" in x for x in last["steps"]), f"видно, что было «не полностью»: {last['steps']}")
        ui.dispatch("nw_undo", {})
        wait_idle(e)
        check(json.dumps(e.settings.get("routes"), sort_keys=True) == routes_before
              and "youtube.com" not in e.settings.get("proxy_list", "") and not e.nw_state()["last"]["can_undo"],
              "«Отменить» — маршруты как было")
        # российский сервис: как сейчас нет — напрямую да
        plan.clear()
        plan.update({("ya.ru", "cur"): services.BLOCKED})
        e.nw_fix("service", "Яндекс")
        check(e.nw_last["route"] == "direct", f"российский сервис — напрямую: {e.nw_last['verdict']}")
        # ни как сейчас, ни через VPN, ни напрямую — через другой сервер
        plan.clear()
        plan.update({("discord.com", "cur"): services.BLOCKED, ("discord.com", "vpn"): services.BLOCKED,
                     ("discord.com", "direct"): services.BLOCKED})
        e.nw_fix("service", "Discord")
        check(e.nw_last["route"].startswith("server:") and "теперь через «" in e.nw_last["verdict"],
              f"через другой сервер: {e.nw_last['verdict']}")
        # нигде не работает — ничего не меняем и честно говорим
        plan.clear()
        plan.update({("api.openai.com", "*"): services.BLOCKED})
        e.nw_fix("service", "ChatGPT")
        check(not e.nw_last["changed"] and e.nw_last["route"] == "" and "не открывается ни" in e.nw_last["verdict"],
              f"нигде не работает: {e.nw_last['verdict']}")
        # работает полностью — ничего не меняем
        plan.clear()
        e.nw_fix("service", "Telegram")
        check(not e.nw_last["changed"] and "качается полностью" in e.nw_last["verdict"], "всё работает — ничего не меняем")
        try:
            e.nw_fix("service", "Нет такого")
            check(False, "неизвестный сервис — ошибка")
        except RuntimeError:
            pass
        # --- программа: известная — подбор, неизвестная — выбор пути ---
        e.nw_fix("app", "Discord")
        check(e.settings["app_routes"].get("Discord"), f"Discord: путь подобран: {e.nw_last['verdict']}")
        try:
            e.nw_fix("app", "mygame.exe")
            check(False, "неизвестную программу без выбора пути не трогаем")
        except RuntimeError as exc:
            check("через VPN или напрямую" in str(exc), str(exc))
        e.nw_fix("app", "mygame.exe", "proxy")
        check(e.settings["app_routes"]["mygame"]["via"] == "proxy", "неизвестная программа — выбранный путь")
        t = e.nw_targets()
        check(any(x["name"] == "YouTube" for x in t["services"]) and any(x["name"] == "Discord" for x in t["apps"]),
              "списки для окна: сервисы и программы")
        # --- сайт: проверка сайта и «работает полностью» ---
        plan.clear()
        plan.update({("nwsite.example", "cur"): services.BLOCKED})
        e.nw_fix("site", "https://nwsite.example/watch")
        check(e.nw_last["name"] == "nwsite.example" and e.nw_last["changed"], f"сайт: {e.nw_last['verdict']}")
        # английский
        i18n.set_lang("en")
        try:
            en = e.nw_state()["last"]["verdict"]
            check(not i18n.CYRILLIC.search(en), f"по-английски: {en}")
        finally:
            i18n.set_lang("ru")
        check(nwmod.service_host(nwmod.service_by_name("YouTube")) == "www.youtube.com", "YouTube проверяется по странице с плеером")
    finally:
        services.check_url, services.stall_test = old_check, old_stall
        engmod.services.whitelist_probe = old_probe
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Реклама убрана (1.31): DNS компьютера после старой «рекламы через DNS» возвращается, файлы удаляются, помощник")
def t_ads_removed():
    from pult import admin_helper, share
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    try:
        # помощник: DNS адаптера — только вернуть прежние адреса или «автоматически»; ставить 127.0.0.1 больше нельзя
        check(admin_helper.dns_commands(["static", "7", "10.0.0.53", "10.0.0.54"])[0][-3:]
              == ["address=10.0.0.53", "register=primary", "validate=no"], "прежние адреса")
        for bad in (["filter", "12", "192.168.1.1"], ["filter", "1"], ["static", "x", "1.1.1.1"],
                    ["static", "1", "1.1.1.1 & calc"], ["run", "1"], ["dhcp", "1", "1.1.1.1"], ["static", "1", "::1"]):
            check(admin_helper.dns_commands(bad) is None, f"помощник не пропускает: {bad}")
        hp = admin_helper.Helper("tok", {}, 0, tmp)
        check(hp._check_run("dns", ["dhcp", "3"]) == "" and hp._check_run("dns", ["dhcp", "3; x"]) != "", "проверка в помощнике")
        # от прошлой версии остались DNS на нашем фильтре, файл списков и старые настройки
        e = make_engine(tmp)
        os.makedirs(e.paths.data_dir, exist_ok=True)
        os.makedirs(e.paths.bin_dir, exist_ok=True)
        with open(e._dns_state_path, "w") as fh:
            json.dump({"adapters": [{"index": 12, "servers": ["192.168.1.1"], "static": False, "gateway": "192.168.1.1"},
                                    {"index": 7, "servers": ["10.0.0.53", "10.0.0.54"], "static": True, "gateway": ""}]}, fh)
        with open(os.path.join(e.paths.bin_dir, "adblock.dat"), "wb") as fh:
            fh.write(b"x")
        os.makedirs(os.path.join(e.paths.data_dir, "adblock"), exist_ok=True)
        calls = []
        e.admin.run = lambda kind, args, timeout=40.0: calls.append((kind, list(args))) or {"ok": True}
        e.startup()
        for _ in range(50):
            if not os.path.isfile(e._dns_state_path):
                break
            time.sleep(0.05)
        check(("dns", ["dhcp", "12"]) in calls and ("dns", ["static", "7", "10.0.0.53", "10.0.0.54"]) in calls
              and not os.path.isfile(e._dns_state_path), f"DNS компьютера — как было до рекламы: {calls}")
        check(not os.path.exists(os.path.join(e.paths.bin_dir, "adblock.dat"))
              and not os.path.exists(os.path.join(e.paths.data_dir, "adblock")), "файлы рекламы удалены")
        # Windows не дала прав — запись остаётся до следующего запуска
        with open(e._dns_state_path, "w") as fh:
            json.dump({"adapters": [{"index": 5, "servers": ["1.1.1.1"], "static": True, "gateway": ""}]}, fh)
        e.admin.run = lambda kind, args, timeout=40.0: {"ok": False, "error": "access denied"}
        e.dns_startup()
        with open(e._dns_state_path) as fh:
            check(json.load(fh)["adapters"][0]["index"] == 5, "не вышло — прежние адреса не теряются")
        # настройки рекламы нигде не показываются и не принимаются
        st = e.state()
        check("ads" not in st and "filter_on" not in st and "block_ads" not in st["settings"], "в окне рекламы нет")
        check(not any(k.startswith("ads_") or k == "block_ads" for k in e.settings), "в настройках рекламы нет")
        r = share.parse({"format": share.FORMAT, "settings": {"block_ads": True, "ads_level": "pro", "dns_encrypted": True}})
        check(r["settings"] == {"dns_encrypted": True} and not r["skipped"], f"старый файл настроек: реклама — молча мимо: {r}")
        cfg = xray.build_run_config(links.parse_link("vless://71111111-1111-4111-8111-111111111111@a.example:443?security=reality&pbk=K&sni=a.com&type=tcp#A"),
                                    dict(e.settings), dict(zip(("socks", "http", "health", "api", "direct", "direct_http", "metrics"),
                                                               range(23100, 23107))), e.paths.access_log, True)
        check(not any(o["tag"] == "adblock" for o in cfg["outbounds"]), "в ядре нет выхода «adblock»")
    finally:
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@case("Способы для Xray: ссылки fm, перебор портов Hysteria2, шум UDP, старое ядро, проверка «16 КБ»")
def t_xray_methods():
    from pult import ladder as lad
    from urllib.parse import quote as _q
    # перебор портов Hysteria2: в адресе и параметром mport
    h = links.parse_link("hysteria2://pw@hy.example.com:443,20000-30000/?sni=a.com&obfs=salamander&obfs-password=x#H")
    fm = h.outbound["streamSettings"]["finalmask"]
    check(h.port == 443 and fm["quicParams"]["udpHop"] == {"ports": "443,20000-30000", "interval": 30}
          and fm["udp"][0]["type"] == "salamander", f"перебор портов из адреса: {fm}")
    h2 = links.parse_link("hy2://pw@hy.example.com:443/?sni=a.com&mport=20000-30000&mportHopInt=10#H")
    check(h2.outbound["streamSettings"]["finalmask"]["quicParams"]["udpHop"] == {"ports": "20000-30000", "interval": 10},
          "перебор портов из mport")
    h3 = links.parse_link("hy2://pw@hy.example.com:20000-30000/?sni=a.com#H")
    check(h3.port == 20000, "только диапазон: основной порт — первый")
    check(links.ports_spec("1-70000") == "" and links.ports_spec("x") == "" and links.ports_spec("443, 8443") == "443,8443",
          "порты проверяются")
    # fm в ссылке: только известные слои
    fmv = json.dumps({"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["10-20"]}}, {"type": "evil"}],
                      "bad": 1})
    v = links.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example.com:443?type=tcp&security=reality&pbk=K"
                         f"&sni=a.com&fm={_q(fmv)}#V")
    check(v.outbound["streamSettings"]["finalmask"] == {"tcp": [{"type": "fragment", "settings": {"packets": "tlshello",
                                                                                                  "lengths": ["10-20"]}}]},
          f"fm: только известные слои: {v.outbound['streamSettings'].get('finalmask')}")
    check(not links.parse_fm("{not json") and not links.parse_fm("x" * 9000), "испорченный или огромный fm — без него")
    # старое ядро: без fm и перебора портов, Salamander остаётся
    old = xray.proxy_outbounds(h, "proxy", False, "26.2.6")[0]["streamSettings"]["finalmask"]
    new = xray.proxy_outbounds(h, "proxy", False, "26.3.27")[0]["streamSettings"]["finalmask"]
    check(old == {"udp": [{"type": "salamander", "settings": {"password": "x"}}]} and "quicParams" in new,
          f"старое ядро — только Salamander: {old}")
    check("finalmask" not in xray.proxy_outbounds(v, "proxy", False, "26.2.6")[0]["streamSettings"]
          and xray.needs_new_core(v, "26.2.6") and not xray.needs_new_core(v, "26.3.27"), "fm у старого ядра — подсказка")
    check(h.outbound["streamSettings"]["finalmask"]["quicParams"], "сам сервер не меняется")
    # шум UDP — «маскировка» для Hysteria2
    n1 = xray.proxy_outbounds(h, "proxy", 1, "26.3.27")[0]["streamSettings"]["finalmask"]["udp"]
    n2 = xray.proxy_outbounds(h, "proxy", 2, "26.3.27")[0]["streamSettings"]["finalmask"]["udp"]
    check([x["type"] for x in n1] == ["salamander", "noise"] and len(n2[1]["settings"]["noise"]) == 2,
          f"шум UDP поверх Salamander: {n1}")
    check(all("packet" not in it for it in n1[1]["settings"]["noise"]), "в шуме не смешаны rand и packet")
    check("noise" not in json.dumps(xray.proxy_outbounds(h, "proxy", 1, "26.2.6")), "старое ядро — без шума")
    hm = lad.way_copy(h, mask=1)
    check(lad.way_kind(hm) == "шум UDP" and lad.way_kind(lad.way_copy(v, mask=2)) == "маскировка 2", "вид способа для предохранителя")
    # мост sing-box: перебор портов
    hs = links.parse_link("hysteria2://pw@hy.example.com:443,20000-30000/?sni=a.com&insecure=1#H")
    check(hs.engine == "singbox" and hs.sb_outbound["server_ports"] == ["20000:30000"] and hs.sb_outbound["hop_interval"] == "30s",
          f"мост sing-box: {getattr(hs, 'sb_outbound', None)}")
    # проверка «16 КБ»
    tmp = tempfile.mkdtemp(prefix="pult-selftest-")
    e = None
    old_probe = tester.probe_data
    try:
        e = make_engine(tmp)
        e._monitor_tick = lambda tick: None
        e.settings["stall_check"] = True
        e.startup()
        e.add_subscription(f"http://127.0.0.1:{WEB}/sub")
        wait_idle(e)
        e.settings["stall_check"] = False  # фоновую проверку после test_all здесь не ждём — вызываем сами
        e.test_all()
        e.settings["stall_check"] = True
        best0 = e.best()
        calls = []

        def fake_probe(paths, servers, stop_event=None, exe=None, mask=None):
            calls.append([s.key for s in servers])
            return [{"ok": s.key != best0.key, "bytes": 16000 if s.key == best0.key else 70000, "ms": 300, "error": ""}
                    for s in servers]
        tester.probe_data = fake_probe
        n = e.stall_check()
        check(n == 1 and best0.result.get("cut") and e.best().key != best0.key, f"обрывающийся сервер — ниже: {n}")
        check(len(calls) == 2 and calls[1] == [best0.key], "перед пометкой — повтор только для него")
        check(any(x["cut"] for x in e.state()["servers"]), "окно видит пометку")
        tester.probe_data = lambda paths, servers, stop_event=None, exe=None, mask=None: [
            {"ok": True, "bytes": 70000, "ms": 300, "error": ""} for _ in servers]
        e.stall_check()
        check(not best0.result.get("cut") and e.best().key == best0.key, "заработал — пометка снята")
        tester.probe_data = lambda paths, servers, stop_event=None, exe=None, mask=None: [
            {"ok": False, "bytes": 0, "ms": None, "error": "x"} for _ in servers]
        check(e.stall_check() == 0 and not any((s.result or {}).get("cut") for s in e.servers),
              "не скачал никто — дело не в серверах, никого не помечаем")
        e.settings["stall_check"] = False
        check(e.stall_check() == 0, "выключено в «Профессиональных» — не проверяет")
    finally:
        tester.probe_data = old_probe
        if e:
            e.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- запуск ----------

def run_all() -> dict:
    install_fakes()
    t0 = time.time()
    order = [c for c in CASES if c.__name__ != "t_i18n"] + [c for c in CASES if c.__name__ == "t_i18n"]
    if "--only" in sys.argv:  # для разработки: python -m pult.selftest --only t_methods,t_i18n
        names = set(sys.argv[sys.argv.index("--only") + 1].split(","))
        order = [c for c in order if c.__name__ in names]
    from pult import elevated
    was = elevated.NO_PROMPT
    elevated.NO_PROMPT = True  # 1.40.2: тесты не показывают окно Windows «Разрешить?» на обычном компьютере
    try:
        for c in order:
            c()
    finally:
        elevated.NO_PROMPT = was
    failed = [r for r in RESULTS if not r["ok"]]
    return {"total": len(RESULTS), "failed": len(failed), "seconds": round(time.time() - t0, 1), "results": RESULTS}


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    report = run_all()
    if "--json" in sys.argv:
        print(json.dumps(report, ensure_ascii=False))
        return
    for r in report["results"]:
        mark = "OK " if r["ok"] else "ОШИБКА"
        print(f"[{mark}] {r['name']}" + ("" if r["ok"] else f"\n        {r['error']}"))
        if not r["ok"] and os.environ.get("GITHUB_ACTIONS") == "true":
            print(diagnostics.gh_annotation("error", r["name"], r["error"] + "\n" + r.get("trace", "")))
    print(f"\nПройдено {report['total'] - report['failed']} из {report['total']} за {report['seconds']} с.")
    sys.exit(1 if report["failed"] else 0)


if __name__ == "__main__":
    main()
