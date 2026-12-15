"""1.39: «Отладка» — где обрывается связь. Цепочка звеньев от сети компьютера до сайтов через VPN.

Каждое звено — ok / warn / error / skip с объяснением простыми словами и, если можно, кнопкой «что сделать».
Первое звено с ошибкой — «обрыв»: дальше смотреть бессмысленно, пока его не починить (звенья после него всё равно
проверяются — так видно, не две ли беды сразу).

Звенья:
  1. Сеть компьютера — есть ли адрес в сети, не просит ли сеть войти (Wi-Fi в кафе).
  2. Интернет без VPN — по адресу и по имени, каждый несколькими адресами (российскими и зарубежными). По адресу да,
     по имени нет — сломан DNS. «Интернета нет» — только если не ответил ни один.
  3. DNS — отвечает ли DNS Windows, кто его назначил (чужой VPN забирает DNS себе — случай Twingate).
  4. Чужие программы — другие VPN, их адаптеры, чужой системный прокси, чужой обход замедлений.
  5. Сервер — открывается ли соединение с сервером из этой сети.
  6. Ядро — запущено ли, слушает ли свой порт.
  7. Через VPN — сайт по имени и «работает полностью» (16 КБ без замирания).
  8. Как браузеры попадают в VPN — системный прокси указывает на программу / TUN: сайт через систему.

Адреса серверов и сетей в итог не попадают: только «да / нет» и понятная причина (итог можно отправить разработчику).
Тексты — сразу на двух языках (L): этот файл не проходит через таблицу переводов i18n.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import os
import socket
import subprocess
import time

from . import conflicts, i18n, netutil, sysproxy, tester

IS_WINDOWS = os.name == "nt"
PROBE_NAME = "http://www.gstatic.com/generate_204"
PROBE_IP = "http://1.1.1.1/cdn-cgi/trace"
DNS_TEST_HOST = "www.gstatic.com"
# 1.39.3: в России 1.1.1.1 и Google бывают закрыты или придушены — «интернета нет» говорим, только если не ответил
# НИ ОДИН адрес: российские (Яндекс, ВК) и зарубежные, по имени и по адресу (адрес — соединение TCP с DNS Яндекса/Google)
PROBE_NAMES = ("http://ya.ru/", PROBE_NAME, "http://vk.com/")
PROBE_TCP = (("77.88.8.8", 53), ("8.8.8.8", 53))
DNS_TEST_HOSTS = ("ya.ru", DNS_TEST_HOST)

DNS_TAKERS = conflicts.DNS_TAKERS
# сеть 100.64.0.0/10 — общий адресный блок (CGNAT): в нём живут Twingate, Tailscale и NetBird
CGNAT = ipaddress.ip_network("100.64.0.0/10")

OK, WARN, ERROR, SKIP = "ok", "warn", "error", "skip"


def L(ru: str, en: str) -> str:
    return en if i18n.lang() == "en" else ru


def _item(step: str, state: str, title: str, detail: str = "", fix: str = "", action: str = "") -> dict:
    return {"step": step, "state": state, "title": title, "detail": detail, "fix": fix, "action": action}


def _ps(cmd: str, timeout: float = 15.0) -> str:
    if not IS_WINDOWS:
        return ""
    return conflicts._ps(cmd, timeout)


def resolve_system(host: str, timeout: float = 6.0) -> tuple[bool, str]:
    """Имя → адрес через DNS Windows (как браузер). getaddrinfo не знает тайм-аута — ждём в отдельном потоке."""
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(socket.getaddrinfo, host, 443, socket.AF_INET, socket.SOCK_STREAM)
    try:
        res = fut.result(timeout=timeout)
        return bool(res), ""
    except concurrent.futures.TimeoutError:
        return False, L("DNS не ответил за %d с" % timeout, "DNS did not answer in %d s" % timeout)
    except OSError as exc:
        return False, netutil.human_error(exc)
    finally:
        ex.shutdown(wait=False)


OK_CODES = (200, 204, 301, 302, 307, 308)  # переадресация — тоже ответ сайта: связь есть


def _get(url: str, port, timeout: float = 8.0) -> tuple[bool, str]:
    try:
        code, _h, _b = netutil.http_get(url, proxy_port=port, timeout=timeout, max_bytes=65536)
        return code in OK_CODES, "" if code in OK_CODES else L("ответ %d" % code, "answer %d" % code)
    except Exception as exc:
        return False, netutil.human_error(exc)


def _host(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0]


def _first(calls: list) -> tuple[bool, str, str]:
    """Несколько проверок сразу: (имя, функция → (ok, ошибка)). → (хоть одна прошла, кто ответил, ошибки остальных)."""
    if not calls:
        return False, "", ""
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(calls)) as ex:
        futs = {ex.submit(fn): name for name, fn in calls}
        res = {}
        for f in concurrent.futures.as_completed(futs):
            try:
                res[futs[f]] = f.result()
            except Exception as exc:  # проверка не должна ронять отладку
                res[futs[f]] = (False, str(exc)[:120])
    good = [n for n, _x in calls if res.get(n, (False,))[0]]
    errs = "; ".join(f"{n}: {res[n][1]}" for n, _x in calls if n in res and not res[n][0])
    return bool(good), ", ".join(good), errs


def probe_direct(direct) -> tuple[tuple, tuple]:
    """Интернет без VPN: по адресу и по имени, каждый — несколькими адресами сразу."""
    by_ip = [(_host(PROBE_IP), lambda: _get(PROBE_IP, direct))]
    if direct is None:  # в режиме TUN прямой выход — только через вход ядра, соединения TCP туда не отправить
        by_ip += [(f"{h}:{p}", (lambda h=h, p=p: (_tcp(h, p)[0], L("нет соединения", "no connection"))))
                  for h, p in PROBE_TCP]
    by_name = [(_host(u), (lambda u=u: _get(u, direct))) for u in PROBE_NAMES]
    return _first(by_ip), _first(by_name)


def resolve_any(timeout: float = 6.0) -> tuple[bool, str, str]:
    """DNS: российское и зарубежное имя сразу. → (хоть одно узналось, какие узнались, что не узналось)."""
    return _first([(h, (lambda h=h: resolve_system(h, timeout))) for h in DNS_TEST_HOSTS])


def dns_servers() -> list[dict]:
    """[{"alias", "servers"}] — DNS, назначенные адаптерам Windows (только включённым)."""
    out = _ps("Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
              "Where-Object {$_.ServerAddresses} | Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json -Compress")
    res = []
    for x in conflicts._json_list(out):
        srv = x.get("ServerAddresses") or []
        res.append({"alias": str(x.get("InterfaceAlias") or ""), "servers": [str(s) for s in
                                                                            (srv if isinstance(srv, list) else [srv])]})
    return res


def nrpt_rules() -> int:
    """Сколько правил NRPT (DNS для отдельных доменов) поставили программы — так корпоративные VPN забирают DNS."""
    out = _ps("(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue | Measure-Object).Count")
    try:
        return int(out.strip() or 0)
    except ValueError:
        return 0


def dns_takers() -> list[str]:
    """Запущенные программы, которые забирают себе DNS (Twingate, Tailscale…)."""
    procs = conflicts.processes(tuple(DNS_TAKERS))
    return sorted({DNS_TAKERS[p["name"]] for p in procs if p["name"] in DNS_TAKERS})


def foreign_dns(servers: list[dict], own_alias: str = "VedomyjVPN") -> list[str]:
    """Адаптеры (не свой), чей DNS — в сети 100.64.0.0/10: его поставил Twingate, Tailscale или похожие."""
    out = []
    for s in servers:
        if s["alias"] == own_alias:
            continue
        for a in s["servers"]:
            try:
                if ipaddress.ip_address(a) in CGNAT:
                    out.append(s["alias"])
                    break
            except ValueError:
                continue
    return sorted(set(out))


def other_names(names: list[str]) -> list[str]:
    return [n.split()[0] for n in names if n]


def _tcp(host: str, port: int, timeout: float = 6.0) -> tuple[bool, int]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, int((time.perf_counter() - t0) * 1000)
    except OSError:
        return False, 0


def run(e, progress=None, stop=None) -> dict:
    """Вся цепочка. e — движок программы. {"items", "broken", "verdict", "fix", "action", "at"}."""
    items: list[dict] = []
    say = progress or (lambda _t: None)
    halt = stop or (lambda: None)
    s = e.settings
    connected = bool(e.connected)
    tun = bool(getattr(e, "tun_active", ""))
    rescue = bool(getattr(e, "rescue", False))

    # 1. сеть компьютера
    say(L("Отладка: сеть компьютера", "Debug: computer network"))
    lan = netutil.lan_ip()
    if not lan and not tun:
        items.append(_item("net", ERROR, L("Компьютер не подключён к сети", "The computer is not connected to a network"),
                           L("Нет адреса ни в одной сети.", "No address in any network."),
                           L("Проверь Wi-Fi или кабель, перезагрузи роутер.", "Check Wi-Fi or the cable, restart the router.")))
    else:
        items.append(_item("net", OK, L("Компьютер подключён к сети", "The computer is connected to a network")))
    halt()

    # 2. интернет без VPN (в TUN — через прямой выход ядра, иначе запрос сам ушёл бы в туннель)
    say(L("Отладка: интернет без VPN", "Debug: internet without VPN"))
    direct = e._direct_http() if tun else None
    if tun and not direct:
        items.append(_item("direct", SKIP, L("Интернет без VPN — не проверить в режиме TUN", "Internet without VPN — can't check in TUN mode")))
        ip_ok = name_ok = None
    else:
        (ip_ok, ip_who, ip_err), (name_ok, name_who, name_err) = probe_direct(direct)
        if ip_ok and name_ok:
            items.append(_item("direct", OK, L("Интернет без VPN работает", "Internet without VPN works"),
                               L(f"ответили: {name_who}", f"answered: {name_who}")))
        elif name_ok:  # по имени открывается — интернет есть, просто часть адресов закрыта провайдером
            items.append(_item("direct", OK, L("Интернет без VPN работает", "Internet without VPN works"),
                               L(f"ответили: {name_who}; по адресу не ответили: {ip_err}",
                                 f"answered: {name_who}; by address no answer: {ip_err}")))
        elif ip_ok:
            items.append(_item("direct", ERROR, L("Без VPN сайты по адресу открываются, по имени — нет",
                                                  "Without VPN sites open by address but not by name"),
                               name_err, L("Это DNS: смотри звено «DNS» ниже.", "That's DNS: see the «DNS» step below.")))
        else:
            items.append(_item("direct", ERROR, L("Интернета нет даже без VPN", "No internet even without VPN"),
                               ip_err, L("Дело не в программе: проверь сеть, роутер или оплату интернета.",
                                         "It's not the app: check the network, the router or your internet bill.")))
    halt()

    # 3. DNS
    say(L("Отладка: DNS", "Debug: DNS"))
    sys_ok, dns_who, sys_err = resolve_any()
    takers = dns_takers()
    servers = dns_servers()
    grabbed = foreign_dns(servers)
    nrpt = nrpt_rules()
    who = ", ".join(takers or grabbed)
    if sys_ok:
        items.append(_item("dns", OK, L("DNS Windows отвечает", "Windows DNS answers"),
                           L(f"узнались: {dns_who}" + (f"; не узнались: {sys_err}" if sys_err else ""),
                             f"resolved: {dns_who}" + (f"; not resolved: {sys_err}" if sys_err else ""))))
    elif who and tun:
        items.append(_item("dns", ERROR, L(f"DNS не отвечает: его забрал {who}", f"DNS doesn't answer: {who} took it over"),
                           L(f"{who} ставит свой DNS, а защита от утечек в режиме TUN не пускает его запросы наружу. "
                             "Поэтому Telegram работает, а сайты нет.",
                             f"{who} sets its own DNS, and leak protection in TUN mode doesn't let its queries out. "
                             "That's why Telegram works but sites don't."),
                           L(f"Нажми «Режим совместимости» или закрой {who}.", f"Press «Compatibility mode» or close {who}."),
                           "compat_on"))
    elif tun:
        items.append(_item("dns", ERROR, L("DNS через туннель не отвечает", "DNS through the tunnel doesn't answer"),
                           sys_err, L("Попробуй «Безопасный режим» — он без TUN.", "Try «Safe mode» — it has no TUN."), "rescue_on"))
    else:
        items.append(_item("dns", ERROR, L("DNS Windows не отвечает", "Windows DNS doesn't answer"), sys_err,
                           L("Сбрось кеш DNS; если не поможет — перезагрузи роутер.",
                             "Flush the DNS cache; if that doesn't help, restart the router."), "flush_dns"))
    if sys_ok and (takers or grabbed or nrpt):
        items.append(_item("dns", WARN if tun else OK,
                           L(f"DNS частично у другой программы: {who or 'правила NRPT'}",
                             f"Part of DNS belongs to another app: {who or 'NRPT rules'}"),
                           L("Сейчас работает, но в режиме TUN может ломаться.", "It works now, but may break in TUN mode.")))
    halt()

    # 4. чужие программы
    say(L("Отладка: другие программы", "Debug: other programs"))
    try:
        sc = e.conflicts_check(force=True)
    except Exception:
        sc = {"vpn": [], "dpi": [], "adapters": []}
    adapters = [a for a in sc.get("adapters", []) if not any(t.lower() in a.lower() for t in other_names(takers))]
    other = sorted(set(sc.get("vpn", [])) | set(takers))
    if other or adapters:
        items.append(_item("others", WARN, L("Включены другие VPN-программы: ", "Other VPN programs are on: ")
                           + ", ".join(other or adapters),
                           L("Две программы, меняющие маршруты и DNS, мешают друг другу.",
                             "Two programs changing routes and DNS get in each other's way."),
                           L("Если что-то не работает — закрой их или включи «Режим совместимости».",
                             "If something doesn't work, close them or turn on «Compatibility mode»."),
                           "compat_on" if tun else ""))
    if sc.get("dpi"):
        items.append(_item("others", WARN, L("Запущен чужой обход замедлений: ", "Another anti-throttling tool is running: ")
                           + ", ".join(sc["dpi"]), L("Два обхода сразу портят друг другу пакеты.",
                                                       "Two such tools at once spoil each other's packets.")))
    port = s.get("http_port", 10809)
    if connected and not tun and s.get("system_proxy", True) and IS_WINDOWS and not sysproxy.is_ours(port):
        items.append(_item("others", ERROR, L("Системный прокси Windows указывает не на программу",
                                              "The Windows system proxy doesn't point to the app"),
                           L("Его поменяла другая программа — браузеры идут мимо VPN.",
                             "Another program changed it — browsers bypass the VPN."),
                           L("Нажми «Вернуть прокси» и закрой другую VPN-программу.", "Press «Restore proxy» and close the other VPN app."),
                           "proxy_fix"))
    if not any(x["step"] == "others" for x in items):
        items.append(_item("others", OK, L("Другие VPN и прокси не мешают", "Other VPNs and proxies don't interfere")))
    halt()

    # 5. сервер
    say(L("Отладка: сервер", "Debug: server"))
    cur = getattr(e, "current", None)
    host, sport = "", 0
    if cur is not None and cur.endpoint and ":" in cur.endpoint:
        host, _, p = cur.endpoint.rpartition(":")
        host = host.strip("[]")
        sport = int(p) if p.isdigit() else 0
    if not host or not sport:
        items.append(_item("server", SKIP, L("Сервер не выбран", "No server selected")))
    elif tun:
        items.append(_item("server", SKIP, L("Сервер: проверяется через ядро (режим TUN)", "Server: checked through the core (TUN mode)")))
    else:
        ok, _ms = _tcp(host, sport)
        if ok:
            items.append(_item("server", OK, L("Сервер доступен из этой сети", "The server is reachable from this network")))
        else:
            items.append(_item("server", ERROR, L("Сервер недоступен из этой сети", "The server is unreachable from this network"),
                               L("Адрес могли заблокировать, или сервер выключен.", "The address may be blocked, or the server is down."),
                               L("Выбери другой сервер или включи «Автонастройку».", "Pick another server or turn on «Auto setup»."),
                               "reconnect"))
    halt()

    # 6–8. ядро, VPN, путь браузеров
    if not connected:
        items.append(_item("core", SKIP, L("VPN выключен — звенья «ядро» и «через VPN» не проверялись",
                                           "VPN is off — the «core» and «through VPN» steps were not checked")))
    else:
        say(L("Отладка: ядро", "Debug: core"))
        health = e.ports.get("health") if hasattr(e, "ports") else None
        alive = bool(getattr(e, "proc", None) and e.proc.alive())
        if alive and health and _tcp("127.0.0.1", int(health), 2.0)[0]:
            items.append(_item("core", OK, L("Ядро работает", "The core works")))
        else:
            items.append(_item("core", ERROR, L("Ядро не работает", "The core doesn't work"),
                               L("Процесс VPN не запущен или не слушает свой порт.", "The VPN process isn't running or doesn't listen on its port."),
                               L("Нажми «Перезапустить VPN».", "Press «Restart VPN»."), "reconnect"))
        halt()
        say(L("Отладка: через VPN", "Debug: through VPN"))
        vok, verr = _get(PROBE_NAME, health, 10.0)
        if vok:
            d = netutil.data_check(health, tester.DATA_URLS, need=16384, timeout=10.0)
            if d.get("ok"):
                items.append(_item("vpn", OK, L("Через VPN сайты открываются полностью", "Sites open fully through the VPN")))
            else:
                items.append(_item("vpn", ERROR, L("Через VPN сайт отвечает, но данные замирают",
                                                   "Through the VPN the site answers, but data stalls"),
                                   d.get("error", ""), L("Похоже на заморозку «16 КБ» — смени сервер или протокол.",
                                                         "Looks like the «16 KB» freeze — switch the server or protocol."),
                                   "reconnect"))
        else:
            items.append(_item("vpn", ERROR, L("Через VPN сайты не открываются", "Sites don't open through the VPN"), verr,
                               L("Сервер не пропускает трафик. Попробуй другой сервер или «Безопасный режим».",
                                 "The server doesn't pass traffic. Try another server or «Safe mode»."), "reconnect"))
        halt()
        say(L("Отладка: путь браузеров", "Debug: browsers' path"))
        if tun:
            tok, terr = _get(PROBE_NAME, None, 10.0)
            if tok:
                items.append(_item("path", OK, L("TUN: программы без настроек прокси идут через VPN",
                                                 "TUN: apps without proxy settings go through the VPN")))
            else:
                items.append(_item("path", ERROR, L("TUN: через систему сайты не открываются", "TUN: sites don't open through the system"),
                                   terr, L("Включи «Безопасный режим» (без TUN) или смени движок TUN.",
                                           "Turn on «Safe mode» (no TUN) or switch the TUN engine."), "rescue_on"))
        elif s.get("system_proxy", True):
            if not IS_WINDOWS or sysproxy.is_ours(port):
                items.append(_item("path", OK, L("Браузеры идут через программу (системный прокси)",
                                                 "Browsers go through the app (system proxy)")))
        else:
            items.append(_item("path", WARN, L("Системный прокси выключен — браузеры идут мимо VPN",
                                               "The system proxy is off — browsers bypass the VPN"),
                               fix=L("Включи «Системный прокси» в настройках.", "Turn on «System proxy» in settings.")))

    broken = next((x for x in items if x["state"] == ERROR), None)
    if broken:
        verdict = L("Обрыв: ", "Break: ") + broken["title"]
    elif any(x["state"] == WARN for x in items):
        verdict = L("Связь работает, но есть предупреждения", "The connection works, but there are warnings")
    else:
        verdict = L("Всё в порядке на всех звеньях", "Everything is fine at every step")
    if rescue:
        verdict += L(" (в безопасном режиме)", " (in safe mode)")
    return {"items": items, "broken": broken["step"] if broken else "", "verdict": verdict,
            "fix": broken["fix"] if broken else "", "action": broken["action"] if broken else "", "at": time.time()}


def report(res: dict) -> str:
    """Текст для разработчика или нейросети: только звенья и причины, без адресов и ключей."""
    mark = {OK: "OK  ", WARN: "WARN", ERROR: "FAIL", SKIP: "SKIP"}
    lines = [res.get("verdict", "")]
    for x in res.get("items", []):
        lines.append(f"[{mark.get(x['state'], '?')}] {x['title']}" + (f" — {x['detail']}" if x.get("detail") else ""))
    return "\n".join(lines)


def flush_dns() -> bool:
    """Сброс кеша DNS Windows (права администратора не нужны)."""
    if not IS_WINDOWS:
        return False
    try:
        return subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=15,
                              creationflags=conflicts.NO_WINDOW).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
