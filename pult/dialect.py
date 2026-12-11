"""Свой протокол VEDOMYJ: шифрование — проверенное (VLESS Encryption ядра Xray), вид трафика — свой «диалект»
у каждого сервера. Своего шифра нет.

1.28 — VEDOMYJ 2, три варианта на одном сервере (программа берёт тот, что работает в этой сети):
• TCP — как в 1.26: обычный HTTP-запрос и ответ «200 OK» (свои у сервера: путь, сайт, браузер, сервер), дальше весь
  поток — печатные знаки (sudoku «текст», энтропия ~6 бит/байт вместо 8) со случайным паддингом;
• HTTP — XHTTP по обычному HTTP/1.1: отдача идёт множеством коротких запросов POST, приём — одним ответом
  на соединение (свой путь и сайт, свой паддинг);
• UDP — mKCP под видом RTP (видеозвонок): каждое соединение на свой порт из блока в 1000 — против блокировок,
  которые морозят TCP-соединения по счётчику пакетов (так в 2026 режут целые сети хостингов).
Шифрование во всех трёх — VLESS Encryption в режиме «полностью случайный вид» с паддингом длин и паузами.

Ограничение: на чужой «стук» сервер не прикидывается веб-сервером — молчит или сбрасывает соединение.
Против белых списков не помогает (там блокируют по адресу).
"""
from __future__ import annotations

import re
import secrets

PROTO_MIN = (26, 10, 21)   # sudoku и header-custom TCP в нужном виде — проверено на 26.11.9
LABEL = "VEDOMYJ"
NAME = "Свой протокол"
PORTS = (80, 8080, 8880, 2052, 2082, 2086, 2095)   # обычные порты HTTP — TCP и HTTP берут первые два свободных
UPORTS = (3478, 3479, 3480, 3481, 5349, 19302, 19303, 19304)   # порты видеозвонков — UDP берёт первый свободный
HOP_FIRST, HOP_BLOCKS, HOP_SIZE = 20000, 12, 1000   # прыжки UDP: свой блок из 1000 портов в 20000–31999
# (ниже 32768, где Linux берёт порты для своих исходящих; занятый блок сервер сдвигает на следующий свободный)
# mKCP варианта UDP: пакет 1300 + 12 (RTP) + 28 (шифр) — проходит и мобильные сети; отдача клиента 20 МБ/с, приём 100
KCP = {"mtu": 1300, "tti": 20, "uplinkCapacity": 20, "downlinkCapacity": 100}
KCP_SERVER = {"mtu": 1300, "tti": 20, "uplinkCapacity": 100, "downlinkCapacity": 20}
KINDS = ("tcp", "http", "udp", "https", "quic")
KIND_NAMES = {"tcp": "", "http": " HTTP", "udp": " UDP", "https": " HTTPS", "quic": " QUIC"}   # приставка к имени сервера
# 1.36 (VEDOMYJ 3): HTTPS — XHTTP одним потоком (stream-one) по TLS с самоподписанным сертификатом на имя «сайта»
# диалекта (клиент закрепляет его отпечаток — ни домена, ни чужого бренда не нужно); QUIC — Hysteria2 (QUIC, BBR)
# под видом видеозвонка (RTP) поверх Salamander. Оба — быстрее старых на сетях с потерями (замер build/proto_bench.py).
HPORTS = (8443, 2053, 2083, 2087, 2096, 9443)   # порты HTTPS — вариант HTTPS берёт первый свободный

_SYL = ("ba", "ve", "do", "mi", "ra", "lo", "ki", "su", "ne", "to", "za", "pe", "ri", "mo", "la", "ny", "te", "vi",
        "go", "sa", "ku", "re", "na", "bo")
_SUB = ("cdn", "static", "img", "media", "api", "files", "assets", "content")
_TLD = ("ru", "net", "com", "io", "su", "org")
_WORDS = ("api", "static", "feed", "media", "assets", "sync", "update", "content", "files", "img", "data", "v1", "v2",
          "v3", "stream", "news", "lib", "events", "chunk", "pkg")
_PARAMS = ("lang", "v", "id", "t", "ref", "page", "s", "rev")
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
       "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0",
       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
       "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36")
_SERVERS = ("nginx", "nginx/1.24.0", "nginx/1.26.3", "openresty", "Apache")
_CTYPES = ("application/octet-stream", "text/plain; charset=utf-8", "application/json", "text/html; charset=utf-8")
_HEX = "0123456789abcdef"

_RX = {
    "path": re.compile(r"/[a-z0-9/]{1,60}"),
    "query": re.compile(r"[a-z]{1,8}=[0-9a-f]{1,16}"),
    "host": re.compile(r"[a-z0-9]{1,12}\.[a-z]{2,12}\.[a-z]{2,4}"),
    "ua": re.compile(r"[A-Za-z0-9 ()/.,;:_-]{10,160}"),
    "server": re.compile(r"[A-Za-z0-9/._-]{2,24}"),
    "ctype": re.compile(r"[a-z/+.-]{3,40}(; charset=utf-8)?"),
}
_RX2 = {   # 1.28: поля вариантов HTTP и UDP (у диалектов 1.26 их нет — тогда только вариант TCP)
    "encPad": re.compile(r"100-\d{1,4}-\d{1,5}(\.\d{1,3}-\d{1,4}-\d{1,5}){1,4}"),
    "xpad": re.compile(r"\d{1,4}-\d{1,4}"),
    "ssrcC": re.compile(r"[0-9a-f]{8}"),
    "ssrcS": re.compile(r"[0-9a-f]{8}"),
}


def make(rnd=None) -> dict:
    """Случайный диалект сервера. rnd(n) → 0…n-1 (для сверки с телефоном — предсказуемый)."""
    rnd = rnd or secrets.randbelow

    def pick(seq):
        return seq[rnd(len(seq))]

    word = "".join(pick(_SYL) for _ in range(3 + rnd(2)))  # 3–4 слога: не похоже на настоящие короткие домены
    path = "/" + "/".join(pick(_WORDS) for _ in range(1 + rnd(3)))
    query = pick(_PARAMS) + "=" + "".join(pick(_HEX) for _ in range(4 + rnd(9)))
    pad_min = 1 + rnd(8)
    d = {"path": path, "query": query, "host": f"{pick(_SUB)}.{word}.{pick(_TLD)}", "ua": pick(_UA),
         "server": pick(_SERVERS), "ctype": pick(_CTYPES), "padMin": pad_min, "padMax": pad_min + 4 + rnd(15)}
    # 1.28 (порядок обращений к rnd — только дописываем в конец: сверка с телефоном)
    d["encPad"] = (f"100-{64 + rnd(137)}-{600 + rnd(801)}.{50 + rnd(41)}-0-{20 + rnd(101)}"
                   f".{30 + rnd(41)}-0-{800 + rnd(2201)}")
    d["xpad"] = f"{50 + rnd(151)}-{600 + rnd(801)}"
    d["rtpPt"] = 96 + rnd(32)
    d["ssrcC"] = "".join(pick(_HEX) for _ in range(8))
    d["ssrcS"] = "".join(pick(_HEX) for _ in range(8))
    d["hop"] = HOP_FIRST + rnd(HOP_BLOCKS) * HOP_SIZE
    return d


def check(d: dict, full: bool = False) -> dict:
    """Диалект попадает в скрипт сервера и настройки ядра: только известные поля и безопасные знаки.
    full — нужны и поля 1.28 (варианты HTTP и UDP); без него они проверяются, только если есть."""
    if not isinstance(d, dict):
        raise ValueError("dialect")
    out = {}
    for key, rx in _RX.items():
        v = d.get(key)
        if not isinstance(v, str) or not rx.fullmatch(v):
            raise ValueError(f"dialect: {key}")
        out[key] = v
    lo, hi = d.get("padMin"), d.get("padMax")
    if not (_int(lo) and _int(hi) and 0 <= lo <= hi <= 40):
        raise ValueError("dialect: padding")
    out["padMin"], out["padMax"] = lo, hi
    if not full and not any(k in d for k in (*_RX2, "rtpPt", "hop")):
        return out
    for key, rx in _RX2.items():
        v = d.get(key)
        if not isinstance(v, str) or not rx.fullmatch(v):
            raise ValueError(f"dialect: {key}")
        out[key] = v
    pt, hop = d.get("rtpPt"), d.get("hop")
    if not (_int(pt) and 96 <= pt <= 127):
        raise ValueError("dialect: rtpPt")
    if not (_int(hop) and HOP_FIRST <= hop < HOP_FIRST + HOP_BLOCKS * HOP_SIZE and (hop - HOP_FIRST) % HOP_SIZE == 0):
        raise ValueError("dialect: hop")
    out["rtpPt"], out["hop"] = pt, hop
    return out


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def hop_range(d: dict) -> str:
    """Порты прыжков UDP: «20000-20999»."""
    return f"{d['hop']}-{d['hop'] + HOP_SIZE - 1}"


def request(d: dict) -> str:
    return (f"GET {d['path']}?{d['query']} HTTP/1.1\r\nHost: {d['host']}\r\nUser-Agent: {d['ua']}\r\n"
            f"Accept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n")


def response(d: dict) -> str:
    return (f"HTTP/1.1 200 OK\r\nServer: {d['server']}\r\nContent-Type: {d['ctype']}\r\n"
            f"Cache-Control: no-store\r\nConnection: keep-alive\r\n\r\n")


def mask(d: dict, password: str) -> dict:
    """Finalmask протокола: внутри (первый слой) — sudoku «текст» с паддингом, снаружи — HTTP-приветствие."""
    d = check(d)
    return {"tcp": [
        {"type": "sudoku", "settings": {"password": password, "ascii": "prefer_ascii",
                                        "paddingMin": d["padMin"], "paddingMax": d["padMax"]}},
        {"type": "header-custom", "settings": {"clients": [[{"delay": 0, "type": "str", "packet": request(d)}]],
                                               "servers": [[{"delay": 0, "type": "str", "packet": response(d)}]]}},
    ]}


def rtp_header(pt: int, ssrc: str) -> list:
    """12 байт заголовка RTP перед каждым пакетом: версия 2, свой тип полезной нагрузки, случайные номер и время,
    постоянный SSRC (так выглядит поток видеозвонка)."""
    return [{"type": "hex", "packet": f"80{pt:02x}"}, {"rand": 6}, {"type": "hex", "packet": ssrc}]


def udp_mask(d: dict, password: str, client: bool = False, hop_ip: str = "") -> dict:
    """Finalmask варианта UDP (первый слой — внутренний): шифрование пакетов mKCP (AES-128-GCM), у клиента «шум»
    (пустые пакеты в начале и раз в 30–60 с), снаружи — заголовок RTP, как у видеозвонка. hop_ip — адрес сервера
    (только IP: так требует ядро): каждое соединение идёт на свой случайный порт из блока прыжков."""
    d = check(d, full=True)
    layers = [{"type": "mkcp-legacy", "settings": {"header": "", "value": password}}]
    if client:
        layers.append({"type": "noise", "settings": {"reset": "30-60", "noise": [{"rand": "40-180", "delay": "5-20"}]}})
    layers.append({"type": "header-custom", "settings": {"client": rtp_header(d["rtpPt"], d["ssrcC"]),
                                                         "server": rtp_header(d["rtpPt"], d["ssrcS"])}})
    if client and hop_ip and _is_ip(hop_ip):
        layers.append({"type": "udphop", "settings": {"mode": "perconnremote", "remoteIPs": [hop_ip.strip("[]")],
                                                      "remotePorts": hop_range(d)}})
    return {"udp": layers}


def xhttp_server(d: dict) -> dict:
    """Вариант HTTP на сервере: путь и сайт диалекта, паддинг запросов — только свой (чужие запросы отвергаются)."""
    d = check(d, full=True)
    return {"path": d["path"], "host": d["host"], "mode": "auto", "xPaddingBytes": d["xpad"]}


def quic_mask(d: dict, password: str) -> dict:
    """1.36: маскировка варианта QUIC (первый слой — внутренний): Salamander (каждый пакет QUIC перемешан паролем —
    не видно, что это QUIC), снаружи — заголовок RTP, как у видеозвонка (тот же, что у варианта UDP)."""
    d = check(d, full=True)
    return {"udp": [{"type": "salamander", "settings": {"password": password}},
                    {"type": "header-custom", "settings": {"client": rtp_header(d["rtpPt"], d["ssrcC"]),
                                                           "server": rtp_header(d["rtpPt"], d["ssrcS"])}}]}


def xhttp_extra(d: dict) -> dict:
    """Вариант HTTP у клиента: свой паддинг запросов (тот же, что ждёт сервер)."""
    d = check(d, full=True)
    return {"xPaddingBytes": d["xpad"]}


def _is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def is_vproto_ss(ss: dict) -> bool:
    """Маскировка своего протокола в streamSettings: TCP (sudoku + HTTP-приветствие) или UDP (mKCP + RTP)."""
    fm = (ss or {}).get("finalmask") or {}
    tcp = {x.get("type") for x in (fm.get("tcp") or []) if isinstance(x, dict)}
    udp = {x.get("type") for x in (fm.get("udp") or []) if isinstance(x, dict)}
    return {"sudoku", "header-custom"} <= tcp or ({"mkcp-legacy", "header-custom"} <= udp and "xdns" not in udp) \
        or {"salamander", "header-custom"} <= udp


def _vless_enc(ob: dict) -> bool:
    try:
        user = ob["settings"]["vnext"][0]["users"][0]
    except (KeyError, IndexError, TypeError):
        return False
    return str(user.get("encryption") or "").startswith("mlkem768x25519plus.")


def kind(srv) -> str:
    """Вариант своего протокола ('tcp', 'http', 'udp', 'https', 'quic') или '' — это не свой протокол."""
    ob = getattr(srv, "outbound", None) or {}
    ss = ob.get("streamSettings") or {}
    if is_vproto_ss(ss):
        return {"kcp": "udp", "hysteria": "quic"}.get(ss.get("network"), "tcp")
    xs = ss.get("xhttpSettings") or {}
    if ss.get("network") == "xhttp" and ss.get("security") == "tls" and xs.get("mode") == "stream-one" \
            and "xPaddingBytes" in (xs.get("extra") or {}) and (ss.get("tlsSettings") or {}).get("pinnedPeerCertSha256"):
        return "https"
    if ss.get("network") == "xhttp" and (ss.get("security") or "none") == "none" and _vless_enc(ob) \
            and xs.get("mode") == "packet-up" and "xPaddingBytes" in (xs.get("extra") or {}):
        return "http"
    return ""


def is_vproto(srv) -> bool:
    """Сервер говорит на своём протоколе (любой из трёх вариантов)."""
    return bool(kind(srv))
