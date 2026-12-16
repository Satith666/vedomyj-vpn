"""Перенос настроек на другой компьютер: файл настроек.

В файл попадают только безопасные и переносимые настройки. Ключ устройства (HWID), порты, доступ из сети,
автозапуск и подобранные под конкретную сеть результаты не переносятся. Ссылки на подписки и свои серверы —
только по отдельной галочке: по ним любой сможет пользоваться VPN.

Чужой файл — недоверенные данные: каждое значение проверяется, неизвестное и неверное пропускается.
"""

from __future__ import annotations

import re
import time

from . import APP_VERSION

FORMAT = "pult-vpn-settings"
MAX_SUBS = 20
MAX_SERVERS = 100


def _bool(v):
    if isinstance(v, bool):
        return v
    raise ValueError


def _choice(*options):
    def check(v):
        if v in options:
            return v
        raise ValueError
    return check


def _hours(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 24 * 90:
        raise ValueError
    return float(v)


def _text(limit: int):
    def check(v):
        if isinstance(v, str) and len(v) <= limit and "\x00" not in v:
            return v
        raise ValueError
    return check


def _host(v):
    if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9.\-]{1,253}(:\d{1,5})?", v):
        return v
    raise ValueError


def _path(v):
    if isinstance(v, str) and v.startswith("/") and len(v) <= 300 and re.fullmatch(r"[\x21-\x7e]+", v):
        return v
    raise ValueError


def _strategy_name(v):
    if v == "" or (isinstance(v, str) and len(v) <= 120 and re.fullmatch(r"[\w .()+\-]+", v)):
        return v
    raise ValueError


def _byedpi_args(v):
    if v == "" or (isinstance(v, str) and len(v) <= 400 and v.startswith("-")
                   and not re.search(r'[\x00-\x1f"&|<>^%]', v)):
        return " ".join(v.split())
    raise ValueError


FIELDS = {
    "mode": _choice("smart", "vpn"),
    "ru_direct": _bool,
    "block_quic": _bool,
    "proxy_list": _text(200_000),
    "direct_list": _text(200_000),
    "block_list": _text(200_000),
    "system_proxy": _bool,
    "autopilot": _bool,
    "game_mode": _bool,
    "auto_connect_on_start": _bool,
    "auto_update_hours": _hours,
    "geo_update_hours": _hours,
    "core_update_hours": _hours,
    "dpi_update_hours": _hours,
    "dpi_main": _choice("", "zapret", "byedpi", "warp", "off"),
    "dpi_fallback": _bool,
    "zapret_enabled": _bool,
    "zapret_strategy": _strategy_name,
    "byedpi_role": _choice("main", "backup", "off"),
    "byedpi_strategy": _byedpi_args,
    "byedpi_custom": _byedpi_args,
    "dpi_youtube": _bool,
    "dpi_discord": _bool,
    "dpi_steam": _bool,
    "dpi_custom": _text(20_000),
    "tun_enabled": _bool,
    "tun_engine": _choice("auto", "xray", "singbox", "tun2proxy"),
    "leak_protection": _bool,
    "tun_compat": _bool,
    "dns_encrypted": _bool,
    "mask_auto": _bool,
    "multi_enabled": _bool,
    "tg_route": _bool,
    "auto_routes": _bool,
    "auto_stall": _bool,
    "torrent_route": _choice("direct", "proxy", "block"),
    "failover": _bool,
    "sub_alerts": _bool,
    "hotkey_enabled": _bool,
    "whitelist_auto": _bool,
    "background": _bool,
    "lan_auth": _bool,
    "ping_host": _host,
    "ping_path": _path,
    "user_agent": _text(200),
}


def export(settings: dict, with_subs: bool = False, with_servers: bool = False) -> dict:
    data = {
        "format": FORMAT, "version": 1, "app": APP_VERSION, "created": time.strftime("%Y-%m-%d %H:%M"),
        "settings": {k: settings[k] for k in FIELDS if k in settings},
    }
    if with_subs:
        data["subscriptions"] = [{"name": m.get("name", ""), "url": m["url"]} for m in settings.get("subscriptions", [])]
    if with_servers:
        sched = [h for h in settings.get("vps_hosts", []) if isinstance(h.get("sched"), dict) and h["sched"].get("key")]
        own = {x for h in sched for x in h["sched"].get("links") or []}
        data["servers"] = [x for x in settings.get("manual_links", []) if x not in own]
        if sched:  # 1.38: расписание — секрет, из которого телефон сам собирает ссылки дня и стучит
            data["sched"] = [{"name": h.get("name", ""), "host": h.get("host", ""),
                              **{k: h["sched"].get(k) for k in SCHED_FIELDS}} for h in sched]
    return data


SCHED_FIELDS = ("key", "uid", "pw", "enc", "ports", "kp", "until", "knock")
MAX_SCHED = 8
_RX_SCHED = {"key": r"[0-9a-f]{64}", "uid": r"[0-9a-fA-F-]{36}", "pw": r"[A-Za-z0-9_-]{16,64}",
             "enc": r"mlkem768x25519plus\.native\.[a-z0-9]+\.[A-Za-z0-9_-]{20,300}", "host": r"[A-Za-z0-9.:\[\]-]{1,253}"}


def _sched_entry(item) -> dict | None:
    """Расписание из файла: только известные поля строго своего вида (иначе запись пропускается)."""
    if not isinstance(item, dict):
        return None
    for k, rx in _RX_SCHED.items():
        if not isinstance(item.get(k), str) or not re.fullmatch(rx, item[k]):
            return None
    ports = item.get("ports")
    if not (isinstance(ports, list) and len(ports) == 3 and all(isinstance(r, list) and len(r) == 3 for r in ports)):
        return None
    flat = [p for r in ports for p in r] + [item.get("kp"), item.get("until")]
    if not all(isinstance(p, int) and not isinstance(p, bool) for p in flat) or not all(0 < p < 65536 for p in flat[:10]) \
            or not isinstance(item.get("knock"), bool) or not (0 < flat[10] < 10 ** 6):
        return None
    name = item.get("name") if isinstance(item.get("name"), str) else ""
    return {"name": name.strip()[:80], "host": item["host"], **{k: item[k] for k in SCHED_FIELDS}}


def parse(data) -> dict:
    """Проверяет чужой файл. Возвращает {settings, subscriptions, servers, skipped}. Ничего не меняет."""
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ValueError("Это не файл настроек Enigma.")
    raw = data.get("settings")
    raw = raw if isinstance(raw, dict) else {}
    settings, skipped = {}, []
    for key, value in raw.items():
        check = FIELDS.get(key)
        if not check:
            if not (key == "block_ads" or str(key).startswith("ads_")):  # реклама из файлов до 1.31 — молча
                skipped.append(str(key)[:40])
            continue
        try:
            settings[key] = check(value)
        except (ValueError, TypeError):
            skipped.append(key)
    subs = []
    for item in (data.get("subscriptions") or [])[:MAX_SUBS] if isinstance(data.get("subscriptions"), list) else []:
        url = item.get("url") if isinstance(item, dict) else None
        name = item.get("name") if isinstance(item, dict) else ""
        if isinstance(url, str) and len(url) <= 4000 and re.match(r"(https?|happ)://", url, re.I) \
                and not url.lower().startswith("happ://crypt"):
            subs.append({"url": url.strip(), "name": name.strip()[:80] if isinstance(name, str) else ""})
        else:
            skipped.append("subscription")
    servers = []
    for link in (data.get("servers") or [])[:MAX_SERVERS] if isinstance(data.get("servers"), list) else []:
        if isinstance(link, str) and "://" in link and len(link) <= 8000 and "\n" not in link.strip():
            servers.append(link.strip())
        else:
            skipped.append("server")
    sched = []
    for item in (data.get("sched") or [])[:MAX_SCHED] if isinstance(data.get("sched"), list) else []:
        e = _sched_entry(item)
        if e:
            sched.append(e)
        else:
            skipped.append("sched")
    return {"settings": settings, "subscriptions": subs, "servers": servers, "sched": sched, "skipped": skipped}
