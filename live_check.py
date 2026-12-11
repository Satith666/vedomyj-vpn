"""«Проверка всего» (1.34.4): программа сама по очереди включает всё, что умеет, проверяет сайты и пишет отчёт.

Запуск: «Проверка всего.bat» (или python live_check.py). Идёт 15–30 минут; всё это время интернет переключается.
Перед запуском закрой Enigma (трей → «Выход») — скрипт попросит сам. На вопрос Windows про права ответь «Да»:
без него не проверить TUN и Zapret.

Что проверяется:
  1. Установка: версия, путь к папке, ядро и списки, свободные порты, другие VPN и чужой zapret.
  2. Подписки: скачиваются ли, сколько серверов работает.
  3. Подключение каждым способом: «Только порты» и TUN тремя движками — сайты на каждом.
  4. Ускорение YouTube и Discord в обоих режимах маршрутизации: Zapret, ByeDPI, WARP и «выкл»;
     открывается ли YouTube и не перезапускается ли VPN при переключении.
  5. Смена сервера и скорость.
  6. AmneziaWG, если есть конфиг.
  7. Файлы из Telegram в «Загрузках».

Настройки человека не меняются: проверка идёт на копии папки data. После себя всё выключает.
В отчёте нет ссылок, ключей, адресов серверов и названий сетей — только имена серверов и итоги.

Ключи:
  --quick     без TUN-движков, кроме выбранного в программе, и без второго режима маршрутизации (5–10 минут)
  --no-open   не открывать отчёт в Блокноте в конце
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP_DIR)

from pult import APP_VERSION, amneziawg, dialect, dpi, geofile, i18n, links, netutil, services, tun, unload, update  # noqa: E402
from pult.engine import Engine  # noqa: E402

# сайты: как их открывает браузер. Любой ответ сервера (даже 403) — «открывается»; ошибка сети или TLS — нет.
SITES = [
    ("Google", "https://www.google.com/generate_204"),
    ("YouTube", "https://www.youtube.com/"),
    ("Видео YouTube", "https://redirector.googlevideo.com/report_mapping"),
    ("Discord", "https://discord.com/api/v9/experiments"),
    ("Telegram", "https://api.telegram.org/"),
    ("Claude", "https://claude.ai/"),
    ("Яндекс", "https://ya.ru/"),
]
YT = [s for s in SITES if s[0] in ("YouTube", "Видео YouTube")]
# 1.35.2: сайты для перебора всех сочетаний — через VPN, ускоряемые и российский
MATRIX_SITES = [s for s in SITES if s[0] in ("Google", "YouTube", "Видео YouTube", "Яндекс")]
MATRIX_TIMEOUT = 10.0
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=8000000"
OTHER_VPN = ("happ", "v2rayn", "nekoray", "nekobox", "hiddify", "throne", "amneziavpn", "outline", "clash",
             "mihomo", "karing", "invisible man", "v2raytun", "streisand", "windscribe", "protonvpn", "nordvpn")
FOREIGN_DPI = ("winws.exe", "goodbyedpi.exe", "ciadpi.exe")
DPI_SERVICES = ("zapret", "goodbyedpi", "winws1", "winws2")

USER: dict = {}  # как было у человека до проверки: способ подключения и маршрутизация

LEVELS = {"ok": "OK", "warn": "!!", "fail": "XX", "info": "--", "skip": ".."}


class Report:
    def __init__(self, scrub, echo: bool = True):
        self.echo = echo
        self.lines: list[str] = []
        self.counts = {"ok": 0, "warn": 0, "fail": 0}
        self.problems: list[str] = []
        self.scrub = scrub

    def head(self, title: str) -> None:
        self._out("")
        self._out(f"== {title} ==")

    def add(self, level: str, text: str) -> None:
        text = self.scrub(text)
        if level in self.counts:
            self.counts[level] += 1
        if level in ("warn", "fail"):
            self.problems.append(f"[{LEVELS[level]}] {text}")
        self._out(f"[{LEVELS[level]}] {text}")

    def _out(self, line: str) -> None:
        self.lines.append(line)
        if self.echo:
            print(line, flush=True)


def app_running() -> bool:
    try:
        with open(os.path.join(APP_DIR, "data", "ui.json"), encoding="utf-8") as f:
            info = json.load(f)
        req = urllib.request.Request(f"http://127.0.0.1:{info['port']}/api/ping", headers={"X-Token": info["token"]})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=2) as resp:
            return resp.status == 200
    except Exception:
        return False


def fetch(url: str, proxy_port: int | None, timeout: float = 12.0, max_bytes: int = 300_000) -> tuple[bool, str, float]:
    """(открылось, что вышло, секунд). proxy_port — HTTP-прокси программы («Только порты»), None — как браузер в TUN.
    Читает не больше max_bytes: для «открывается ли» этого хватает."""
    t0 = time.monotonic()
    req = urllib.request.Request(url, headers={"User-Agent": netutil.BROWSER_UA, "Accept": "*/*"})
    try:
        try:
            resp = netutil.make_opener(proxy_port).open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:  # сервер ответил (403, 404…) — значит, сайт открывается
            return True, str(exc.code), time.monotonic() - t0
        with resp:
            got = 0
            while got < max_bytes:
                chunk = resp.read(65536)
                if not chunk:
                    break
                got += len(chunk)
            status = resp.status
        dt = time.monotonic() - t0
        return True, f"{status}, {got // 1024} КБ" if got >= 1024 else str(status), dt
    except Exception as exc:  # noqa: BLE001 — в отчёт любую причину
        return False, netutil.human_error(exc)[:160], time.monotonic() - t0


def check_sites(r: Report, label: str, proxy_port: int | None, sites=SITES) -> dict:
    res = {}
    for name, url in sites:
        ok, what, dt = fetch(url, proxy_port)
        res[name] = ok
        r.add("ok" if ok else "fail", f"{label}: {name} — {'открывается' if ok else 'НЕ открывается'} ({what}, {dt:.1f} с)")
    return res


def speed(proxy_port: int | None) -> float | None:
    t0 = time.monotonic()
    ok, what, dt = fetch(SPEED_URL, proxy_port, timeout=40, max_bytes=8_000_000)
    if not ok:
        return None
    try:
        kb = int(what.split(", ")[1].split()[0])
    except (IndexError, ValueError):
        return None
    dt = time.monotonic() - t0
    return kb * 1024 * 8 / dt / 1e6 if dt > 0 and kb else None


def core_pid(e) -> int | None:
    p = getattr(e.proc, "proc", None)
    return getattr(p, "pid", None)


def tasklist() -> list[str]:
    if os.name != "nt":
        return []
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20,
                             encoding=tun.CONSOLE_ENC, errors="replace", creationflags=0x08000000).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    return [ln.split('","')[0].strip('"').lower() for ln in out.splitlines() if ln.strip()]


def services_running() -> list[str]:
    if os.name != "nt":
        return []
    found = []
    for name in DPI_SERVICES:
        try:
            out = subprocess.run(["sc", "query", name], capture_output=True, text=True, timeout=10,
                                 encoding=tun.CONSOLE_ENC, errors="replace", creationflags=0x08000000).stdout or ""
        except (OSError, subprocess.SubprocessError):
            continue
        if "RUNNING" in out:
            found.append(name)
    return found


def other_vpn_adapters() -> list[str]:
    if os.name != "nt":
        return []
    cmd = ("Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.Name -ne '%s' -and "
           "$_.InterfaceDescription -match '%s' } | ForEach-Object { $_.InterfaceDescription }") % (tun.ADAPTER, tun.TUNNEL_RX)
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True,
                             text=True, timeout=30, encoding=tun.CONSOLE_ENC, errors="replace",
                             creationflags=0x08000000).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return []
    return sorted({ln.strip() for ln in out.splitlines() if ln.strip()})


# ---------- этапы ----------

def stage_install(r: Report, e) -> None:
    r.head("1. Установка")
    r.add("info", f"Enigma {APP_VERSION}, Windows: {'да' if os.name == 'nt' else 'нет'}")
    path_ok = APP_DIR.isascii() and " " not in APP_DIR
    r.add("ok" if path_ok else "warn", "Путь к папке программы — латиница без пробелов" if path_ok else
          "В пути к папке программы русские буквы или пробелы — программа работает, но сборка для Android и "
          "некоторые движки могут сбоить. Лучше папка вроде C:\\Enigma")
    r.add("ok" if e.paths.xray_exists() else "fail", f"Ядро Xray: {e.xray_ver or 'нет'}")
    r.add("ok" if e.paths.geo_ready() else "warn",
          "Списки сайтов на месте" if e.paths.geo_ready() else "Списков сайтов нет — работает встроенный короткий список")
    age = e.paths.geo_age_days()
    if age is not None:
        r.add("ok" if age < 14 else "warn", f"Списки сайтов: {int(age)} дн. назад")
    for name in ("socks_port", "http_port"):
        port = int(e.settings[name])
        free = netutil.is_port_free(port)
        r.add("ok" if free else "fail", f"Порт {port} {'свободен' if free else 'ЗАНЯТ другой программой (Happ, v2rayN?)'}")
    procs = tasklist()
    vpn = sorted({p for p in procs if any(v.replace(" ", "") in p.replace(" ", "") for v in OTHER_VPN)})
    r.add("warn" if vpn else "ok", f"Другие VPN-программы запущены: {', '.join(vpn)}" if vpn else "Других VPN-программ не видно")
    dpi_procs = sorted({p for p in procs if p in FOREIGN_DPI})
    svcs = services_running()
    if dpi_procs or svcs:
        r.add("warn", "Уже работает чужой обход замедлений (" + ", ".join(dpi_procs + svcs) + ") — он мешает Zapret "
              "программы. Останови его службу или закрой программу, которая его запустила")
    else:
        r.add("ok", "Чужого zapret и GoodbyeDPI не видно")
    adapters = other_vpn_adapters()
    r.add("warn" if adapters else "ok", f"Включённые адаптеры других VPN: {', '.join(adapters)}" if adapters
          else "Включённых адаптеров других VPN нет")
    r.add("info", f"TUN: {'можно' if e.tun_supported else 'нельзя на этом компьютере'}; "
                  f"Zapret: {'скачан' if e.dpi_paths.zapret_installed() else 'не скачан'}; "
                  f"ByeDPI: {'скачан' if e.dpi_paths.byedpi_installed() else 'не скачан'}")
    adapter = tun.physical_ifindex() if os.name == "nt" else 0
    if os.name == "nt":
        r.add("ok" if adapter else "warn", "Основной адаптер сети найден" if adapter else
              "Основной адаптер сети не найден — Zapret не включится вместе с TUN (используй «Только порты»)")


def stage_subs(r: Report, e) -> list:
    r.head("2. Подписки и серверы")
    if e.settings["subscriptions"]:
        try:
            e.update_subscription()
            r.add("ok", f"Подписки обновились: {len(e.settings['subscriptions'])}")
        except Exception as exc:  # noqa: BLE001
            r.add("warn", f"Подписки не обновились ({exc}) — проверяю на сохранённом списке")
    else:
        r.add("warn", "Подписок нет — проверяю только свои серверы")
    if not e.servers:
        r.add("fail", "Серверов нет совсем — дальше проверять нечего")
        return []
    t0 = time.monotonic()
    working = e.test_all()
    r.add("ok" if working else "fail", f"Серверов работает: {working} из {len(e.servers)} "
                                        f"(проверка заняла {time.monotonic() - t0:.0f} с)")
    pool = e.ranked_pool()[:5]
    for s in pool:
        res = s.result or {}
        r.add("info", f"  лучший: {s.name} — пинг {res.get('ping_ms', '?')} мс")
    return pool


def connect_round(r: Report, e, best, label: str, tun_engine: str | None) -> bool:
    s = e.settings
    s["tun_enabled"] = bool(tun_engine)
    if tun_engine:
        s["tun_engine"] = tun_engine
    e.stop_dpi()
    t0 = time.monotonic()
    try:
        e.connect(best)
    except Exception as exc:  # noqa: BLE001
        r.add("fail", f"{label}: не подключилось — {exc}")
        return False
    dt = time.monotonic() - t0
    if tun_engine and e.tun_active != tun_engine:
        why = e.tun_error or "без объяснения"
        r.add("fail", f"{label}: TUN этим движком не включился ({why}); программа работает через "
                      f"{'TUN ' + e.tun_active if e.tun_active else 'системный прокси'}")
    else:
        r.add("ok", f"{label}: подключилось к «{best.name}» за {dt:.1f} с")
    port = None if e.tun_active else int(s["http_port"])
    time.sleep(2)
    res = check_sites(r, label, port)
    try:
        loc = services.exit_info(port).get("loc", "")
        r.add("info", f"{label}: страна выхода — {loc or 'не узнал'}")
    except Exception:  # noqa: BLE001
        pass
    return all(res.values())


def stage_connect(r: Report, e, pool: list, quick: bool) -> None:
    r.head("3. Подключение каждым способом")
    best = pool[0]
    rounds = [("Только порты", None)]
    if e.tun_supported:
        mine = e.settings.get("tun_engine", "auto")
        engines = list(tun.ENGINES) if not quick else [mine if mine in tun.ENGINES else "xray"]
        rounds += [(f"TUN: {tun.ENGINE_NAMES[x]}", x) for x in engines]
    else:
        r.add("skip", "TUN на этом компьютере недоступен (нужны права администратора)")
    for label, engine in rounds:
        connect_round(r, e, best, label, engine)
        e.disconnect(quiet=True)
        time.sleep(1)


def _ensure_strategy(r: Report, e, which: str) -> bool:
    s = e.settings
    key = "zapret_strategy" if which == "zapret" else "byedpi_strategy"
    if s.get(key):
        return True
    r.add("info", f"{'Zapret' if which == 'zapret' else 'ByeDPI'}: стратегия ещё не подобрана — подбираю (это 2–5 минут)")
    try:
        got = e.pick_zapret() if which == "zapret" else e.pick_byedpi()
    except Exception as exc:  # noqa: BLE001
        r.add("fail", f"Подбор не удался: {exc}")
        return False
    if not got or not s.get(key):
        r.add("warn", "Подбор не нашёл рабочей стратегии")
        return False
    return True


def stage_accel(r: Report, e, pool: list, quick: bool) -> None:
    r.head("4. Ускорение YouTube и Discord")
    user = USER  # подключение — как у человека (TUN или порты)
    e.settings["tun_enabled"] = bool(user.get("tun_enabled")) and e.tun_supported
    if user.get("tun_engine"):
        e.settings["tun_engine"] = user["tun_engine"]
    try:
        e.connect(pool[0])
    except Exception as exc:  # noqa: BLE001
        r.add("fail", f"Не подключилось для проверки ускорения: {exc}")
        return
    port = None if e.tun_active else int(e.settings["http_port"])
    how = f"TUN {e.tun_active}" if e.tun_active else "Только порты"
    r.add("info", f"Подключение для проверки: {how}")
    methods = [("off", "выкл")]
    if e.dpi_supported:
        methods.append(("zapret", "Zapret"))
    methods += [("byedpi", "ByeDPI"), ("warp", "WARP")]
    modes = [("vpn", "Всё через VPN")] + ([] if quick else [("smart", "Экономный")])
    for mode, mode_name in modes:
        e.settings["mode"] = mode
        e.reconnect(urgent=True)
        for main, title in methods:
            if main in ("zapret", "byedpi") and not _ensure_strategy(r, e, main):
                r.add("skip", f"{mode_name} + {title}: пропускаю — нет стратегии")
                continue
            pid0 = core_pid(e)
            log_n = len(e.logs)
            try:
                e.set_dpi({"dpi_main": main, "dpi_fallback": False})
                if main == "off":
                    e.stop_dpi()
                    got = ""
                else:
                    got = e.start_dpi(verify=(main == "warp"))
            except Exception as exc:  # noqa: BLE001
                r.add("fail", f"{mode_name} + {title}: не включилось — {exc}")
                continue
            if main != "off" and got != main:
                why = e.dpi_errors.get(main, "")
                r.add("fail", f"{mode_name} + {title}: не включилось{(' — ' + why) if why else ''} (работает: {got or 'ничего'})")
                continue
            time.sleep(2)
            new_logs = list(e.logs)[log_n:]
            hot = any("без переподключения" in ln for ln in new_logs)
            same = pid0 is not None and pid0 == core_pid(e)
            if main != "off" or mode != "vpn":
                r.add("ok" if (hot or same) else "warn",
                      f"{mode_name} + {title}: {'VPN не перезапускался' if (hot or same) else 'VPN переподключился при включении'}")
            res = check_sites(r, f"{mode_name} + {title}", port, YT)
            if main != "off":
                try:
                    d = e.check_dpi()
                    ok = all((d.get(k) or {}).get("ok") for k in ("youtube", "discord"))
                    r.add("ok" if ok else "fail", f"{mode_name} + {title}: проверка ускорения — "
                                                  f"YouTube {'да' if (d.get('youtube') or {}).get('ok') else 'НЕТ'}, "
                                                  f"Discord {'да' if (d.get('discord') or {}).get('ok') else 'НЕТ'}")
                except Exception as exc:  # noqa: BLE001
                    r.add("warn", f"{mode_name} + {title}: проверка ускорения не прошла — {exc}")
            if not all(res.values()):
                r.add("info", f"  ↳ {mode_name} + {title}: YouTube не открывается этим путём")
    e.stop_dpi()
    e.settings["mode"] = user.get("mode", "vpn")
    e.disconnect(quiet=True)


# ---------- 1.35.2: все сочетания ----------

def matrix_servers(e, pool: list) -> list:
    """[(подпись, сервер)]: лучший обычный и лучший каждого особого вида — свой протокол (TCP, HTTP, UDP),
    DNS-туннель, Hysteria2, TUIC/AnyTLS. Особые берутся, даже если проверка серверов их забраковала:
    именно их и нужно проверить с ускорением."""
    picks = [("обычный", pool[0])] if pool else []
    groups: dict = {}
    for srv in e.servers:
        if srv.stub or not srv.supported or srv.engine == "awg":
            continue
        k = dialect.kind(srv)
        if k:
            label = "свой протокол " + k.upper()
        elif links.is_xdns(srv):
            label = "DNS-туннель"
        elif links.kind_of(srv) == "hy2":
            label = "Hysteria2"
        elif links.kind_of(srv) == "singbox":
            label = "TUIC/AnyTLS"
        else:
            continue
        groups.setdefault(label, []).append(srv)
    order = ["свой протокол TCP", "свой протокол HTTP", "свой протокол UDP", "DNS-туннель", "Hysteria2", "TUIC/AnyTLS"]
    for label in order:
        lst = groups.get(label) or []
        if lst:
            lst.sort(key=lambda x: (not (x.result or {}).get("ok"), (x.result or {}).get("ping_ms") or 10 ** 6))
            picks.append((label, lst[0]))
    return picks


def server_ip(srv) -> str:
    h = (srv.address or "").strip("[]")
    if srv.pinned_ip:
        return srv.pinned_ip
    try:
        import ipaddress
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    try:
        import socket
        return socket.getaddrinfo(h, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (OSError, UnicodeError, IndexError):
        return ""


def zapret_excludes(e, srv) -> str:
    """Есть ли адрес сервера в исключениях zapret: «да», «НЕТ» или пусто (не узнать)."""
    try:
        strat = e._zapret_by_name(e.settings.get("zapret_strategy", ""))
        path = dpi.exclude_file(strat["args"]) if strat else ""
        ip = server_ip(srv)
        if not path or not ip:
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            have = {ln.strip() for ln in f}
        return "да" if ip in have else "НЕТ"
    except Exception:  # noqa: BLE001
        return ""


def accel_on(e, main: str) -> str:
    """Включить ускорение main (off/zapret/byedpi/warp). '' — получилось, иначе причина."""
    try:
        e.set_dpi({"dpi_main": main, "dpi_fallback": False})
        if main == "off":
            e.stop_dpi()
            return ""
        got = e.start_dpi(verify=(main == "warp"))
    except Exception as exc:  # noqa: BLE001
        return str(exc)[:160] or "ошибка"
    if got != main:
        return e.dpi_errors.get(main, "") or f"работает: {got or 'ничего'}"
    return ""


def stage_matrix(r: Report, e, pool: list, quick: bool) -> dict:
    """Все сочетания «сервер × подключение × режим × ускорение» сами, без настроек человека (на копии data).
    Таблица в конце и вывод: какое ускорение ломает какой сервер. Возвращает таблицу (для самопроверки)."""
    r.head("5. Все сочетания: сервер × подключение × режим × ускорение")
    s = e.settings
    s.update(exp_proto=True, exp_xdns=True)  # копия data: особые серверы проверяются, даже если эксперимент выключен
    servers = matrix_servers(e, pool)
    if not servers:
        r.add("skip", "Серверов для проверки нет")
        return {}
    r.add("info", "Серверы: " + "; ".join(f"{label} — «{srv.name}»" for label, srv in servers))
    accels = [("off", "без ускорения")]
    if e.dpi_supported:
        if _ensure_strategy(r, e, "zapret"):
            accels.append(("zapret", "Zapret"))
    if _ensure_strategy(r, e, "byedpi"):
        accels.append(("byedpi", "ByeDPI"))
    accels.append(("warp", "WARP"))
    ways = [("порты", None)]
    if e.tun_supported and not quick:
        mine = USER.get("tun_engine") if USER.get("tun_engine") in tun.ENGINES else "xray"
        ways.append((f"TUN {tun.ENGINE_NAMES[mine]}", mine))
    table: dict = {}
    for label, srv in servers:
        for way, engine in ways:
            # TUN — только без ускорения и с Zapret (zapret сильнее всего зависит от адаптера); обычный сервер
            # ещё и в «Экономном»: особые серверы в нём ведут себя так же, как во «Всё через VPN»
            modes = [("vpn", "Всё через VPN")]
            if label == "обычный" and engine is None and not quick:
                modes.append(("smart", "Экономный"))
            s["tun_enabled"] = bool(engine)
            if engine:
                s["tun_engine"] = engine
            for mode, mode_name in modes:
                s["mode"] = mode
                e.stop_dpi()
                row = f"{label} · {way} · {mode_name}"
                try:
                    e.connect(srv)
                except Exception as exc:  # noqa: BLE001
                    r.add("fail", f"{row}: не подключилось — {exc}")
                    table[row] = {m: None for m, _ in accels}
                    continue
                if engine and e.tun_active != engine:
                    r.add("warn", f"{row}: TUN этим движком не включился ({e.tun_error or 'без объяснения'})")
                port = None if e.tun_active else int(s["http_port"])
                cells = table.setdefault(row, {})
                for main, title in accels:
                    if engine and main not in ("off", "zapret"):
                        continue
                    why = accel_on(e, main)
                    if why:
                        r.add("fail", f"{row} + {title}: ускорение не включилось — {why}")
                        cells[main] = None
                        continue
                    time.sleep(2)
                    got = {}
                    for name, url in MATRIX_SITES:
                        ok, what, dt = fetch(url, port, timeout=MATRIX_TIMEOUT)
                        got[name] = (ok, what)
                    n_ok = sum(1 for ok, _ in got.values() if ok)
                    cells[main] = (n_ok, len(got))
                    parts = ", ".join(f"{n} {'да' if ok else 'НЕТ (' + what + ')'}" for n, (ok, what) in got.items())
                    extra = ""
                    if main == "zapret":
                        ex = zapret_excludes(e, srv)
                        extra = f"; адрес сервера в исключениях zapret: {ex}" if ex else ""
                    base = cells.get("off")
                    level = "ok" if n_ok == len(got) else ("fail" if main != "off" and base and base[0] > n_ok else "warn")
                    r.add(level, f"{row} + {title}: {parts}{extra}")
            e.stop_dpi()
            e.disconnect(quiet=True)
            time.sleep(1)
    # таблица и вывод
    r._out("")
    r._out("Таблица (открылось сайтов из " + str(len(MATRIX_SITES)) + "; «—» не проверялось, «х» не включилось):")
    head = ["", *[t for _, t in accels]]
    rows = [head] + [[row, *[("—" if m not in cells else "х" if cells[m] is None else f"{cells[m][0]}")
                             for m, _ in accels]] for row, cells in table.items()]
    width = [max(len(x[i]) for x in rows) for i in range(len(head))]
    for x in rows:
        r._out("  " + "  ".join(x[i].ljust(width[i]) for i in range(len(head))))
    r._out("")
    n_before = r.counts["fail"] + r.counts["warn"]
    for row, cells in table.items():
        base = cells.get("off")
        if base is None and "off" in cells:
            r.add("fail", f"Вывод: «{row}» не работает даже без ускорения — дело в сервере или подключении")
            continue
        if not base:
            continue
        if base[0] < base[1]:
            r.add("warn", f"Вывод: «{row}» без ускорения открывает {base[0]} из {base[1]}")
        off_ = [t for m, t in accels if m != "off" and m in cells and cells[m] is None]
        if off_:
            r.add("warn", f"Вывод: с «{row}» не включилось: {', '.join(off_)}")
        broke = [t for m, t in accels if m != "off" and cells.get(m) and cells[m][0] < base[0]]
        if broke:
            r.add("fail", f"Вывод: с «{row}» ломается: {', '.join(broke)}")
    if r.counts["fail"] + r.counts["warn"] == n_before:
        r.add("ok", "Вывод: все серверы работают, ускорение ничего не ломает")
    return table


def stage_switch(r: Report, e, pool: list) -> None:
    r.head("6. Смена сервера и скорость")
    if len(pool) < 2:
        r.add("skip", "Рабочий сервер один — менять не на что")
        return
    e.settings["tun_enabled"] = False
    try:
        e.connect(pool[0])
    except Exception as exc:  # noqa: BLE001
        r.add("fail", f"Не подключилось: {exc}")
        return
    port = int(e.settings["http_port"])
    mbit = speed(port)
    r.add("ok" if mbit and mbit > 5 else "warn", f"Скорость через «{pool[0].name}»: "
                                                  f"{f'{mbit:.1f} Мбит/с' if mbit else 'не замерилась'}")
    pid0 = core_pid(e)
    t0 = time.monotonic()
    try:
        e.connect(pool[1])
    except Exception as exc:  # noqa: BLE001
        r.add("fail", f"Смена сервера не удалась: {exc}")
        return
    dt = time.monotonic() - t0
    r.add("ok", f"Смена на «{pool[1].name}» за {dt:.1f} с{' без перезапуска ядра' if pid0 == core_pid(e) else ''}")
    check_sites(r, "После смены", port, SITES[:2])
    e.disconnect(quiet=True)


def stage_awg(r: Report, e) -> None:
    r.head("7. AmneziaWG")
    awg = [s for s in e.servers if getattr(s, "engine", "") == "awg"]
    if not awg:
        r.add("skip", "Конфигов AmneziaWG нет")
        return
    unload.write_livecheck_mark(APP_DIR, awg=True)  # прервут здесь — туннель уберёт следующий запуск
    for srv in awg[:2]:
        t0 = time.monotonic()
        try:
            e.connect(srv)
        except Exception as exc:  # noqa: BLE001
            r.add("fail", f"AmneziaWG «{srv.name}»: не включилось — {exc}")
            continue
        r.add("ok" if e.awg_active else "warn", f"AmneziaWG «{srv.name}»: включился за {time.monotonic() - t0:.1f} с")
        time.sleep(3)
        check_sites(r, f"AmneziaWG «{srv.name}»", None, SITES[:2] + SITES[3:5])
        try:
            e.disconnect_awg(quiet=True)
        except Exception as exc:  # noqa: BLE001
            r.add("warn", f"AmneziaWG не выключился сам: {exc}")


def stage_files(r: Report, e) -> None:
    r.head("8. Файлы из Telegram")
    dirs = update.download_dirs()
    r.add("info", f"Где ищу: {len(dirs)} папки (Загрузки, Загрузки/Telegram Desktop, рабочий стол)")
    ups = update.find_files()
    r.add("info", f"Файлов обновления новее этой версии: {len(ups)}" + (f" (самый новый — {ups[0]['version']})" if ups else ""))
    lists = geofile.find_files(e.paths)
    r.add("info", f"Файлов списков новее стоящих: {len(lists)}" + (f" (от {lists[0]['date']})" if lists else ""))


# ---------- запуск ----------

def copy_data(dst: str) -> None:
    src = os.path.join(APP_DIR, "data")
    skip = {"reports", "update", "window", "livecheck", "access.log", "config.json", "test_config.json", "xray.pid",
            "ui.json", "admin_helper.json"}
    shutil.copytree(src, dst, ignore=lambda d, names: [n for n in names if d == src and n in skip])


JOB: list = []    # задание Windows «закрыть всё вместе с проверкой» (дескриптор нельзя отпускать)
CLOSE: list = []  # обработчик закрытия окна (ссылку нужно хранить)
_closing: list = []


def close_cleanup(e) -> None:
    """Окно проверки закрывают крестиком: у Windows на уборку ~5 секунд. Процессы проверки закроет само
    задание Windows; здесь — то, что живёт отдельно: туннель AmneziaWG, ускорение и копия data с подписками."""
    if _closing:
        return
    _closing.append(1)
    if e.admin.port and (e.awg_active or (e.awg.client and e.awg.running())):  # без помощника — не спрашивать права
        try:
            e.admin.run("awg", ["/uninstalltunnelservice", amneziawg.TUNNEL], timeout=3)
        except Exception:  # noqa: BLE001
            pass
    try:
        e.admin.shutdown()  # помощник с правами сам остановит zapret и TUN, которые запускал
    except Exception:  # noqa: BLE001
        pass
    shutil.rmtree(unload.livecheck_dir(APP_DIR), ignore_errors=True)


def main(args: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print("Проверка всего — Enigma", APP_VERSION)
    print("Программа сама включит по очереди все способы подключения и ускорения и проверит сайты.")
    print("Это 25–45 минут: проверяются все сочетания серверов (и твоего протокола) с каждым ускорением.")
    print("Твои настройки не меняются — проверка работает на их копии. Интернет будет переключаться — не пугайся.\n")
    if app_running():
        print("Сначала закрой Enigma: правый клик по значку в трее → «Выход». Жду…")
        for _ in range(200):
            time.sleep(3)
            if not app_running():
                break
        else:
            print("Программа так и не закрылась — проверку не начинаю.")
            return 2
    quick = "--quick" in args
    if not os.path.isfile(os.path.join(APP_DIR, "data", "settings.json")):
        print("Программу ещё ни разу не запускали — сначала запусти её и добавь подписку.")
        return 2
    state = unload.livecheck_state(APP_DIR)
    if state == "running":
        print("«Проверка всего» уже идёт в другом окне — дождись её конца.")
        return 2
    before = unload.read_livecheck_mark(APP_DIR) or {}
    # 1.35: всё, что запустит проверка, закроется вместе с ней — даже если окно закрыть крестиком
    JOB.append(unload.kill_children_on_exit())
    base = unload.livecheck_dir(APP_DIR)
    if state == "leftover":  # прошлую проверку прервали — сначала убрать, что от неё осталось
        left = unload.kill_in_dir(os.path.join(APP_DIR, "bin"), {os.getpid()}) if os.name == "nt" else []
        print("Убрал остатки прерванной проверки" + (f": {', '.join(sorted(set(left)))}" if left else "") + ".")
    shutil.rmtree(base, ignore_errors=True)
    work = os.path.join(base, "data")
    os.makedirs(base, exist_ok=True)
    unload.write_livecheck_mark(APP_DIR)
    copy_data(work)
    e = Engine(APP_DIR, lambda *a, **k: None, data_dir=work)
    if before.get("awg") and e.awg.client and e.awg.running():
        try:
            e.admin.run("awg", ["/uninstalltunnelservice", amneziawg.TUNNEL])
        except Exception:  # noqa: BLE001
            pass
    CLOSE.append(unload.on_console_close(lambda: close_cleanup(e)))
    print("Остановить проверку — Ctrl+C в этом окне (или просто закрой окно: всё выключится само).\n")
    i18n.set_lang("ru")
    s = e.settings
    USER.update({k: s.get(k) for k in ("tun_enabled", "tun_engine", "mode")})
    # фоновая автоматика не должна вмешиваться: проверка сама решает, что включать
    s.update(autopilot=False, auto_connect_on_start=False, system_proxy=False, kill_switch=False, collect_until=0,
             family_dht=False, autostart=False, app_update=False, dpi_bg_pick=False)
    for k in ("last_core_check", "last_geo_check", "app_update_checked", "last_dpi_check"):
        s[k] = time.time()
    r = Report(e._scrub_secrets)
    started = time.monotonic()
    t_text = time.strftime("%Y-%m-%d %H:%M")
    try:
        e.startup()
        stage_install(r, e)
        pool = stage_subs(r, e)
        if pool:
            for stage in (lambda: stage_connect(r, e, pool, quick), lambda: stage_accel(r, e, pool, quick),
                          lambda: stage_matrix(r, e, pool, quick), lambda: stage_switch(r, e, pool), lambda: stage_awg(r, e)):
                try:
                    stage()
                except Exception as exc:  # noqa: BLE001 — один сломанный этап не должен ронять остальные
                    r.add("fail", f"Этап упал: {exc}")
                    r.lines.append(e._scrub_secrets(traceback.format_exc()[-1200:]))
                    try:
                        e.stop_dpi()
                        e.disconnect(quiet=True)
                    except Exception:  # noqa: BLE001
                        pass
        stage_files(r, e)
    except KeyboardInterrupt:
        r.add("warn", "Проверку остановили вручную")
    finally:
        for step in (e.stop_dpi, lambda: e.disconnect_awg(quiet=True) if e.awg_active else None, e.shutdown):
            try:
                step()
            except BaseException:  # noqa: BLE001 — второй Ctrl+C во время уборки не должен её оборвать
                pass
        log_tail = [e._scrub_secrets(ln) for ln in list(e.logs)[-80:]]
    minutes = (time.monotonic() - started) / 60
    head = [f"Enigma {APP_VERSION} — проверка всего {t_text}, заняла {minutes:.0f} мин",
            f"Итог: хорошо {r.counts['ok']}, замечаний {r.counts['warn']}, ошибок {r.counts['fail']}", ""]
    if r.problems:
        head += ["Что не так:"] + ["  " + p for p in r.problems] + [""]
    text = "\n".join(head + ["Подробно:"] + r.lines + ["", "== Журнал программы во время проверки (последние строки) =="]
                     + log_tail) + "\n"
    out_dir = e.paths.reports_dir
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"live-check-{time.strftime('%Y%m%d-%H%M')}.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    shutil.rmtree(base, ignore_errors=True)  # копия данных (с подписками) и метка запуска не остаются на диске
    print("\n" + "=" * 60)
    print(head[1])
    print("Отчёт:", path)
    print("В нём нет ссылок, ключей и адресов — его можно целиком отправить в чат.")
    if os.name == "nt" and "--no-open" not in args:
        subprocess.Popen(["notepad.exe", path], creationflags=unload.BREAKAWAY)  # Блокнот переживает проверку
    return 1 if r.counts["fail"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
