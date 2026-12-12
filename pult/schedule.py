"""1.38: «Расписание» и «Стук в дверь» для своего сервера.

Расписание. При установке программа и сервер получают общий секрет. Из секрета и номера дня оба сами вычисляют
«диалект дня» своего протокола (pult/dialect.py: вид HTTP-приветствия, паддинг, заголовки RTP, ключ VLESS в
«случайном» виде с паддингом дня). Порты: три набора («слота»), день d берёт слот d % 3. Сервер держит сразу
вчерашний, сегодняшний и завтрашний день — смена в 04:00 по Москве ничего не рвёт, часы телефона могут врать
на день. Настройки сервера на DAYS дней вперёд программа считает сама и отдаёт серверу один раз; через ~полгода —
«Продлить» (ключи и порты те же, ссылки не меняются).

Стук в дверь. Порты расписания закрыты для всех (пакеты молча отбрасываются — порт выглядит пустым). Программа
перед подключением шлёт на отдельный порт UDP один пакет: время + случайное число + подпись секретом (HMAC-SHA256).
Сервер проверяет подпись и время (±2 мин), не принимает повтор того же пакета и на 12 ч открывает порты расписания
только для этого адреса. Уже идущие соединения не рвутся. SSH и другие ссылки сервера не закрываются никогда.

Своего шифра нет: шифрование — VLESS Encryption ядра Xray, подпись — стандартный HMAC-SHA256.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import socket
import struct
import time

DAY_SHIFT = 3600           # граница дня — 01:00 UTC (04:00 по Москве: ночью рестарт службы почти никому не мешает)
DAYS = 365                 # на сколько дней вперёд сервер получает настройки (≈25 КБ в сжатом виде)
RENEW_LEFT = 30            # «Продлить» — когда осталось меньше месяца
KINDS = ("tcp", "http", "udp")
KNOCK_VER = 1
KNOCK_LEN = 1 + 8 + 16 + 16
KNOCK_SKEW = 120           # с: допустимое расхождение часов
KNOCK_EVERY = 2 * 3600     # с: стук повторяется, пока программа работает с сервером (сервер помнит адрес 12 ч)
KNOCK_HOLD = 12 * 3600
_RX_KEY = re.compile(r"[0-9a-f]{64}")
_RX_NATIVE = re.compile(r"^mlkem768x25519plus\.native\.([a-z0-9]+)\.([A-Za-z0-9_-]{20,})$")


def new_key() -> str:
    return os.urandom(32).hex()


def check_key(key: str) -> bytes:
    if not isinstance(key, str) or not _RX_KEY.fullmatch(key):
        raise ValueError("schedule key")
    return bytes.fromhex(key)


def day_of(t: float | None = None) -> int:
    return int(((time.time() if t is None else t) - DAY_SHIFT) // 86400)


def slot(day: int) -> int:
    return day % 3


class Drbg:
    """Предсказуемый поток чисел из секрета (HMAC-SHA256 по счётчику) — одинаковый на ПК, телефоне и в проверках.
    rnd(n) → 0…n-1 без перекоса (лишние значения отбрасываются)."""

    def __init__(self, key: bytes, label: str):
        self.key, self.label, self.n, self.buf = key, label.encode(), 0, b""

    def _bytes(self, k: int) -> bytes:
        while len(self.buf) < k:
            self.buf += hmac.new(self.key, self.label + b":" + str(self.n).encode(), hashlib.sha256).digest()
            self.n += 1
        out, self.buf = self.buf[:k], self.buf[k:]
        return out

    def rnd(self, n: int) -> int:
        if n <= 0:
            raise ValueError("rnd")
        limit = (1 << 32) // n * n
        while True:
            x = struct.unpack(">I", self._bytes(4))[0]
            if x < limit:
                return x % n


def dialect_for(key: str, day: int) -> dict:
    from . import dialect
    return dialect.make(rnd=Drbg(check_key(key), f"vedomyj-dialect:{day}").rnd)


def knock_key(key: str) -> bytes:
    """Ключ стука — свой (из общего секрета), чтобы сервер не хранил сам секрет расписания в службе стука."""
    return hmac.new(check_key(key), b"vedomyj-knock", hashlib.sha256).digest()


def enc_for(native: str, pad: str) -> str:
    """Открытая часть ключа VLESS в «полностью случайном» виде с паддингом дня (как делает скрипт сервера)."""
    m = _RX_NATIVE.fullmatch(native or "")
    if not m:
        raise ValueError("vless key")
    return f"mlkem768x25519plus.random.{m.group(1)}.{pad}.{m.group(2)}"


def effective_day(sched: dict, t: float | None = None) -> int:
    """День для ссылок: сегодняшний, но не дальше последнего дня, который есть у сервера (тогда он держит его)."""
    d = day_of(t)
    until = int(sched.get("until") or d)
    return min(d, until)


def links_for(sched: dict, host: str, name: str, day: int) -> list[tuple[str, str]]:
    """Ссылки дня: [(вариант, ссылка)] — TCP, HTTP, UDP на портах слота дня."""
    from . import dialect, vps
    dial = dialect_for(sched["key"], day)
    ports = sched["ports"][slot(day)]
    enc = enc_for(sched["enc"], dial["encPad"])
    uid, pw = sched["uid"], sched["pw"]
    base = f"{name} · {NAME}"
    return [("tcp", vps.make_proto_link(host, ports[0], uid, enc, dial, pw, base)),
            ("http", vps.make_proto_http_link(host, ports[1], uid, enc, dial, base + dialect.KIND_NAMES["http"])),
            ("udp", vps.make_proto_udp_link(host, ports[2], uid, enc, dial, pw, base + dialect.KIND_NAMES["udp"], 0))]


NAME = "Расписание"


def server_inbounds(key: str, uid: str, pw: str, day: int) -> list[dict]:
    """Входы службы расписания для одного дня. Порты — метки слота ("__S0T__"…), ключ VLESS — метки __TTL__ и
    __DECKEY__ (закрытая часть ключа остаётся на сервере)."""
    from . import vps
    dial = dialect_for(key, day)
    s = slot(day)
    dec = f"mlkem768x25519plus.random.__TTL__.{dial['encPad']}.__DECKEY__"
    cfg = vps.proto_server_config(dial, uid, pw, decryption=dec,
                                  ports=(f"__S{s}T__", f"__S{s}H__", f"__S{s}U__", "__X__", "__X__"))
    out = []
    for ib, kind in zip(cfg["inbounds"][:3], KINDS):
        out.append(dict(ib, tag=f"sched-{day}-{kind}"))
    return out


def server_days(key: str, uid: str, pw: str, first: int, count: int = DAYS) -> dict[int, str]:
    """{день: текст «вход,вход,вход»} — кусок списка входов; сервер склеивает три соседних дня."""
    import json
    return {d: ",".join(json.dumps(ib, separators=(",", ":"), ensure_ascii=True) for ib in server_inbounds(key, uid, pw, d))
            for d in range(first, first + count)}


# ---------- стук ----------

def knock_packet(key: str, t: float | None = None, nonce: bytes | None = None) -> bytes:
    ts = int(time.time() if t is None else t)
    nonce = nonce or os.urandom(16)
    body = bytes([KNOCK_VER]) + struct.pack(">Q", ts) + nonce
    return body + hmac.new(knock_key(key), body, hashlib.sha256).digest()[:16]


def knock_valid(kkey: bytes, packet: bytes, now: float, seen: dict) -> bool:
    """Та же проверка, что у службы на сервере (её текст — KNOCK_DAEMON): подпись, время, без повторов."""
    if len(packet) != KNOCK_LEN or packet[0] != KNOCK_VER:
        return False
    body, mac = packet[:-16], packet[-16:]
    if not hmac.compare_digest(hmac.new(kkey, body, hashlib.sha256).digest()[:16], mac):
        return False
    ts = struct.unpack(">Q", body[1:9])[0]
    if abs(now - ts) > KNOCK_SKEW:
        return False
    nonce = body[9:25]
    for k in [k for k, v in seen.items() if now - v > 2 * KNOCK_SKEW + 60]:
        del seen[k]
    if nonce in seen:
        return False
    seen[nonce] = now
    return True


def knock(host: str, port: int, key: str, bind_ip: str = "", tries: int = 3) -> bool:
    """Постучать: несколько одинаково подписанных пакетов (UDP может потерять один). True — отправлено."""
    try:
        infos = socket.getaddrinfo(host, int(port), 0, socket.SOCK_DGRAM)
    except (OSError, ValueError):
        return False
    pkt = knock_packet(key)
    for fam, _t, _p, _c, addr in infos[:2]:
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                if bind_ip and fam == socket.AF_INET:
                    try:
                        s.bind((bind_ip, 0))  # мимо туннеля — с настоящего адреса компьютера
                    except OSError:
                        pass
                for _ in range(tries):
                    s.sendto(pkt, addr)
                    time.sleep(0.05)
            return True
        except OSError:
            continue
    return False
