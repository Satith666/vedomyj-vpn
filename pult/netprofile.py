"""Профили сетей: какая сеть сейчас — домашняя или чужая (открытый Wi-Fi в кафе, гостинице, аэропорту).

В чужой сети программа сама включает VPN, пускает весь трафик через него и включает kill switch.
Чужой считается открытая сеть Wi-Fi (без пароля) и сети, которые человек сам отметил чужими.
Сеть, отмеченная своей, — всегда своя. Проводная сеть — своя.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
import time

IS_WINDOWS = sys.platform == "win32"

# значения из вывода netsh на английской и русской Windows (это шаблоны поиска, а не сообщения)
AUTH_RX = "^(wpa|wep|open|открыт|shared|общ|owe)"
CIPHER_RX = "^(ccmp|gcmp|tkip|wep|none|нет)$"
OPEN_RX = "^(open|открыт)"
NONE_RX = "^(none|нет)$"
PATTERNS = (AUTH_RX, CIPHER_RX, OPEN_RX, NONE_RX)


def parse_netsh(text: str) -> dict:
    """Вывод «netsh wlan show interfaces» (на любом языке Windows) → {"ssid", "open", "connected"}."""
    ssid, auths, ciphers, connected = "", [], [], False
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        low = key.lower()
        if low == "ssid":
            ssid = value
            connected = True
        elif re.match(AUTH_RX, value, re.I):
            auths.append(value)
        elif re.match(CIPHER_RX, value, re.I):
            ciphers.append(value)
    auth = auths[0] if auths else ""
    is_open = bool(connected and (re.match(OPEN_RX, auth, re.I) or (not auth and any(
        re.match(NONE_RX, c, re.I) for c in ciphers))))
    return {"ssid": ssid, "open": is_open, "connected": connected, "auth": auth}


def current(runner=None) -> dict:
    """Текущая сеть Wi-Fi: {"kind": "wifi"|"wired"|"", "ssid", "open"}. runner — подмена в самопроверке."""
    if runner is not None:
        text = runner()
    elif IS_WINDOWS:
        try:
            raw = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, timeout=8,
                                 creationflags=0x08000000).stdout
        except (OSError, subprocess.SubprocessError):
            return {"kind": "", "ssid": "", "open": False}
        try:
            text = raw.decode("oem")  # netsh пишет в кодировке консоли
        except (LookupError, UnicodeDecodeError):
            text = raw.decode("utf-8", "replace")
    else:
        return {"kind": "", "ssid": "", "open": False}
    info = parse_netsh(text)
    if info["connected"] and info["ssid"]:
        return {"kind": "wifi", "ssid": info["ssid"], "open": info["open"]}
    return {"kind": "wired", "ssid": "", "open": False}


def classify(net: dict, trusted: list, untrusted: list) -> str:
    """'public' — чужая сеть, 'home' — своя."""
    ssid = net.get("ssid", "")
    if net.get("kind") != "wifi" or not ssid:
        return "home"
    if ssid in trusted:
        return "home"
    if ssid in untrusted or net.get("open"):
        return "public"
    return "home"


# ---------- 1.29: «паспорт» сети без интернета ----------
# Раньше сеть узнавалась по внешнему IP (запрос к Cloudflare). В России Cloudflare режут, а у мобильных и
# «серых» адресов первые цифры IP меняются — память сети терялась, и программа подбирала всё заново.
# Теперь сеть узнаётся по роутеру: MAC-адрес шлюза по умолчанию (у каждого роутера свой). Сам адрес не хранится —
# только короткий хеш.

_GW_CACHE: dict = {"at": 0.0, "id": ""}
GW_TTL = 60.0
_RX_GW = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s", re.M)
_RX_MAC = re.compile(r"([0-9a-f]{2}(?:[-:][0-9a-f]{2}){5})", re.I)


def parse_gateways(route_text: str) -> list[str]:
    """IP шлюзов по умолчанию из вывода «route print -4» (маршруты 0.0.0.0/0; «On-link» у TUN — не шлюз)."""
    return _RX_GW.findall(route_text or "")


def parse_mac(arp_text: str, ip: str) -> str:
    """MAC-адрес для ip из вывода «arp -a»."""
    for line in (arp_text or "").splitlines():
        parts = line.split()
        if parts and parts[0] == ip:
            m = _RX_MAC.search(line)
            if m:
                return m.group(1).lower().replace("-", ":")
    return ""


def local_id(runner=None, now: float | None = None) -> str:
    """Короткий хеш роутера этой сети ('' — не узнать). runner(cmd) -> текст — подмена в самопроверке."""
    now = time.time() if now is None else now
    if runner is None and now - _GW_CACHE["at"] < GW_TTL:
        return _GW_CACHE["id"]

    def run(cmd: list[str]) -> str:
        if runner is not None:
            return runner(cmd)
        if not IS_WINDOWS:
            return ""
        try:
            raw = subprocess.run(cmd, capture_output=True, timeout=8, creationflags=0x08000000).stdout
        except (OSError, subprocess.SubprocessError):
            return ""
        try:
            return raw.decode("oem")
        except (LookupError, UnicodeDecodeError):
            return raw.decode("utf-8", "replace")
    mac = ""
    for gw in parse_gateways(run(["route", "print", "-4", "0.0.0.0"]))[:3]:  # у TUN своего MAC нет — берём роутер
        mac = parse_mac(run(["arp", "-a", gw]), gw)
        if mac and mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            break
        mac = ""
    out = hashlib.sha1(f"gw|{mac}".encode()).hexdigest()[:12] if mac else ""
    if runner is None:
        _GW_CACHE.update(at=now, id=out)
    return out
