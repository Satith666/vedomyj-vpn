"""Лаборатория с «цензором» (для GitHub, Ubuntu, sudo; после build/server_check.py — Xray и основной сервер уже стоят).

Три сети на одной машине, как в build/proto_bench.py: «клиент» (своё сетевое пространство), «сервер» (сама машина)
и «интернет» (ещё одно пространство с обычным адресом 11.22.33.44: там веб-сервер и UDP-эхо). Между клиентом и
сервером — «цензор»: правила nftables и tc в пространстве клиента, которые ведут себя как ТСПУ в 2026 году.

Помехи (по очереди):
  чистая сеть         — всё должно работать: данные туда и обратно сходятся по SHA-256, UDP через VPN идёт;
  плохая мобильная    — задержка и потери (tc netem): всё должно работать, только медленнее;
  обрыв после 16 КБ   — TCP-соединения замирают после 16 КБ ответа: TCP-варианты обязаны «упасть» (проверка
                        цензора), UDP-варианты обязаны работать, пинг при этом проходит (видно, что «пинг врёт»);
  без UDP             — UDP-варианты обязаны упасть, TCP — работать;
  бан адреса          — по основному адресу не работает ничего, по запасному (второй адрес сервера) — всё;
  много рукопожатий   — только для сведения: заморозка на 120 с при >3 подключениях к адресу сразу.

Проверка проверки: «обязан упасть» — тоже проверка. Если вариант прошёл там, где цензор должен был его остановить,
или прошёл сервер с неверным ключом, — сломана сама лаборатория, итог красный.
Плюс на чистой сети: 60 секунд под нагрузкой без обрывов и подключение заново после разрыва сети меньше чем за 20 с.

Ссылки и ключи не печатаются: только названия вариантов и адреса лаборатории (10.231.0.x).
Запуск: sudo python3 build/censor_lab.py [--quick]
Итог: [OK]/[FAIL] построчно, censor-lab.json в корне, таблица в сводку GitHub; код выхода 1, если есть красное.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "build"))
import proto_bench as pb  # noqa: E402
from pult import links  # noqa: E402

CNS, WNS = pb.CNS, pb.WNS
HOST_C, ALT_C = pb.HOST_C, "10.231.0.3"   # основной адрес сервера и запасной (второй IP у VPS)
V6_C, V6_CL = "fd77::1", "fd77::2"        # 1.38.3: IPv6 сервера и клиента в лаборатории (бан IPv4 не трогает IPv6)
WEB_IP, WEB_PORT, ECHO_PORT = pb.WEB_IP, 8080, 9999
DL_N, UL_N, SOAK_N = 1 << 20, 256 * 1024, 64 * 1024
TMP = tempfile.gettempdir()

LAB_WEB = r'''
import hashlib, http.server, socket, socketserver, sys, threading
def make_block():
    out, h = bytearray(), b"enigma-lab"
    while len(out) < (1 << 20):
        h = hashlib.sha256(h).digest()
        out += h
    return bytes(out[:1 << 20])
BLOCK = make_block()
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path.startswith("/ping"):
            self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers(); return
        n = int(self.path.split("n=")[1]) if "n=" in self.path else len(BLOCK)
        self.send_response(200); self.send_header("Content-Length", str(n))
        self.send_header("Content-Type", "application/octet-stream"); self.end_headers()
        try:
            off = 0
            while off < n:
                part = BLOCK[:min(n - off, len(BLOCK))]
                self.wfile.write(part); off += len(part)
        except OSError:
            pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        h = hashlib.sha256()
        try:
            while n > 0:
                got = self.rfile.read(min(n, 1 << 16))
                if not got:
                    break
                h.update(got); n -= len(got)
        except OSError:
            pass
        body = h.hexdigest().encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
def echo(ip, port):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((ip, port))
    while True:
        d, a = u.recvfrom(65535); u.sendto(d, a)
threading.Thread(target=echo, args=(sys.argv[1], int(sys.argv[3])), daemon=True).start()
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
'''

UDP_CLIENT = r'''
import socket, struct, sys
port, ip, dport = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
ok = 0
try:
    t = socket.create_connection(("127.0.0.1", port), timeout=8)
    t.sendall(b"\x05\x01\x00")
    if t.recv(2) != b"\x05\x00":
        raise SystemExit(print(0))
    t.sendall(b"\x05\x03\x00\x01" + bytes(4) + b"\x00\x00")
    r = t.recv(32)
    if len(r) < 10 or r[1] != 0:
        raise SystemExit(print(0))
    baddr, bport = socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0]
    if baddr == "0.0.0.0":
        baddr = "127.0.0.1"
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(4)
    head = b"\x00\x00\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", dport)
    for i in range(5):
        msg = b"enigma-%d" % i
        u.sendto(head + msg, (baddr, bport))
        try:
            d, _ = u.recvfrom(4096)
            ok += d[10:] == msg
        except OSError:
            pass
except OSError:
    pass
print(ok)
'''


def make_block() -> bytes:
    out, h = bytearray(), b"enigma-lab"
    while len(out) < (1 << 20):
        h = hashlib.sha256(h).digest()
        out += h
    return bytes(out[:1 << 20])


BLOCK = make_block()


def expected_sha(n: int) -> str:
    data = (BLOCK * (n // len(BLOCK) + 1))[:n]
    return hashlib.sha256(data).hexdigest()


sh = pb.sh


def ns(cmd: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return sh(f"ip netns exec {CNS} {cmd}", timeout)


# ---------- «цензор» ----------

CENSOR = {
    "clean": ("чистая сеть", "", ""),
    "mobile": ("плохая мобильная: 120 мс, потери 2 %", "", ""),
    "tcp16k": ("обрыв TCP после 16 КБ", "", "meta l4proto tcp ct reply bytes > 16384 drop"),
    "noudp": ("без UDP", "meta l4proto udp drop", ""),
    "ipban": ("бан основного адреса сервера", f"ip daddr {HOST_C} drop", ""),
    "burst": ("много рукопожатий сразу (для сведения)",
              f"ip daddr @frozen drop\n    tcp flags syn ip daddr {HOST_C} ct count over 3 "
              "add @frozen { ip daddr timeout 120s } drop", ""),
}


def censor(profile: str) -> bool:
    """Включает помеху profile в пространстве клиента. False — правила не приняты (тогда помеху не проверяем)."""
    ns("nft delete table inet censor 2>/dev/null")
    pb.set_profile(*((60, 0, 2.0) if profile == "mobile" else (0, 0, 0.0)))
    _, out_rule, in_rule = CENSOR[profile]
    if not out_rule and not in_rule:
        return True
    rules = ("table inet censor {\n  set frozen { type ipv4_addr; flags timeout; }\n"
             "  chain out {\n    type filter hook output priority 0; policy accept;\n    oifname \"lo\" accept\n"
             f"    {out_rule}\n  }}\n"
             "  chain inp {\n    type filter hook input priority 0; policy accept;\n    iifname \"lo\" accept\n"
             f"    {in_rule}\n  }}\n}}\n")
    path = os.path.join(TMP, "censor-lab.nft")
    with open(path, "w", encoding="utf-8") as f:
        f.write(rules)
    r = ns(f"nft -f {path}")
    if r.returncode != 0:
        print(f"[INFO] Цензор «{CENSOR[profile][0]}»: nftables не принял правила — {r.stderr.strip()[-200:]}", flush=True)
        return False
    ns("conntrack -F 2>/dev/null")  # старые соединения не должны пройти мимо новых правил
    return True


# ---------- клиенты ----------

class Variant:
    def __init__(self, name: str, kind: str, link: str, expect_dead: bool = False):
        self.name, self.kind, self.link, self.expect_dead = name, kind, link, expect_dead
        self.port = 0
        self.proc: subprocess.Popen | None = None
        self.main = False  # основной вход сервера (он слушает и IPv6)


def start_client(v: Variant, port: int, address: str = HOST_C) -> bool:
    if address == HOST_C:
        link = v.link
    elif ":" in address:  # IPv6 — только основной вход: адрес в скобках после @
        link = v.link.replace(f"@{HOST_C}:", f"@[{address}]:")
    else:  # второй IPv4: везде (у «Своего UDP» адрес есть и внутри маскировки)
        link = v.link.replace(HOST_C, address)
    srv = links.parse_link(link)
    if srv is None:
        return False
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
                         "settings": {"udp": True, "ip": "127.0.0.1"}}],
           "outbounds": [dict(srv.outbound, tag="proxy")] + list(srv.extra_outbounds or [])}
    path = os.path.join(TMP, f"censor-lab-{port}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    test = subprocess.run([pb.XRAY, "run", "-test", "-c", path], capture_output=True, text=True, env=pb.ENV)
    if test.returncode != 0:
        print(f"[INFO] {v.name}: ядро не принимает настройки — {(test.stdout + test.stderr).strip()[-200:]}", flush=True)
        return False
    logf = open(os.path.join(TMP, f"censor-lab-{port}.log"), "w", encoding="utf-8")  # для разбора неудач
    v.proc = subprocess.Popen(["ip", "netns", "exec", CNS, pb.XRAY, "run", "-c", path], stdout=logf,
                              stderr=subprocess.STDOUT, env=pb.ENV)
    v.port = port
    return True


def stop_client(v: Variant) -> None:
    if v.proc:
        v.proc.terminate()
        try:
            v.proc.wait(5)
        except subprocess.TimeoutExpired:
            v.proc.kill()
    v.proc, v.port = None, 0


# ---------- замеры ----------

def probe_ping(port: int, t: int) -> bool:
    r = ns(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time {t} -x socks5h://127.0.0.1:{port} "
           f"http://{WEB_IP}:{WEB_PORT}/ping", t + 10)
    return r.stdout.strip() == "204"


def probe_dl(port: int, n: int, t: int) -> tuple[bool, int, float]:
    out = os.path.join(TMP, f"censor-lab-dl-{port}.bin")
    if os.path.exists(out):
        os.remove(out)
    r = ns(f"curl -s -o {out} -w '%{{time_total}}' --max-time {t} -x socks5h://127.0.0.1:{port} "
           f"'http://{WEB_IP}:{WEB_PORT}/dl?n={n}'", t + 10)
    try:
        data = open(out, "rb").read()
    except OSError:
        data = b""
    try:
        sec = float(r.stdout.strip() or 0)
    except ValueError:
        sec = 0.0
    ok = len(data) == n and hashlib.sha256(data).hexdigest() == expected_sha(n)
    mbps = len(data) * 8 / sec / 1e6 if ok and sec > 0 else 0.0
    return ok, len(data), mbps


def probe_ul(port: int, t: int) -> bool:
    src = os.path.join(TMP, "censor-lab-up.bin")
    if not os.path.exists(src):
        with open(src, "wb") as f:
            f.write(BLOCK[:UL_N])
    r = ns(f"curl -s --max-time {t} -x socks5h://127.0.0.1:{port} --data-binary @{src} "
           f"-H 'Content-Type: application/octet-stream' http://{WEB_IP}:{WEB_PORT}/up", t + 10)
    return r.stdout.strip() == hashlib.sha256(BLOCK[:UL_N]).hexdigest()


def probe_udp(port: int) -> int:
    path = os.path.join(TMP, "censor-lab-udp.py")
    with open(path, "w", encoding="utf-8") as f:
        f.write(UDP_CLIENT)
    r = ns(f"{sys.executable} -I {path} {port} {WEB_IP} {ECHO_PORT}", 60)
    try:
        return int(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return 0


def measure(v: Variant, slow: bool = False, quick_fail: bool = False) -> dict:
    t = 45 if slow else (10 if quick_fail else 25)
    ping = probe_ping(v.port, min(t, 15))
    dl, got, mbps = probe_dl(v.port, DL_N, t)
    ul = probe_ul(v.port, t) if (dl or not quick_fail) else False
    return {"ping": ping, "dl": dl, "dl_bytes": got, "ul": ul, "mbps": round(mbps, 1), "works": dl and ul}


# ---------- итог ----------

RESULTS: list[dict] = []


def verdict(name: str, ok: bool, detail: str = "", info: bool = False) -> None:
    RESULTS.append({"name": name, "ok": ok, "info": info, "detail": detail})
    mark = "INFO" if info else ("OK" if ok else "FAIL")
    print(f"[{mark}] {name}" + (f" — {detail}" if detail else ""), flush=True)


def variants() -> list[Variant]:
    out = []
    for name, link in pb.proto_links():
        kind = "udp" if ("UDP" in name or "QUIC" in name) else "tcp"
        out.append(Variant(name, kind, link))
    for name, link in pb.main_links():
        out.append(Variant(name.replace(" (для сравнения)", ""), "tcp", link))
        out[-1].main = True
    return out


def broken_variant(vs: list[Variant]) -> Variant | None:
    """Сервер с неверным ключом: через него не должно пройти ничего (проверка, что лаборатория умеет краснеть)."""
    for v in vs:
        m = re.match(r"vless://([0-9a-fA-F-]{36})@", v.link)
        if m:
            return Variant("Неверный ключ (проверка проверки)", v.kind,
                           v.link.replace(m.group(1), "00000000-0000-4000-8000-000000000000", 1), expect_dead=True)
    return None


def soak(v: Variant, seconds: int = 60) -> tuple[int, int]:
    good = total = 0
    end = time.time() + seconds
    while time.time() < end:
        ok, _, _ = probe_dl(v.port, SOAK_N, 10)
        good += ok
        total += 1
        time.sleep(3)
    return good, total


def reconnect(v: Variant, down_s: int = 5, limit: int = 20) -> float | None:
    ns("ip link set vbc1 down")
    time.sleep(down_s)
    ns("ip link set vbc1 up")
    ns(f"ip -6 addr add {V6_CL}/64 dev vbc1 nodad 2>/dev/null")  # на случай, если адрес всё же стёрся
    t0 = time.time()
    while time.time() - t0 < limit:
        ok, _, _ = probe_dl(v.port, SOAK_N, 5)
        if ok:
            return time.time() - t0
        time.sleep(1)
    return None


def main() -> int:
    if os.geteuid() != 0:
        print("Нужен root: sudo python3 build/censor_lab.py")
        return 2
    quick = "--quick" in sys.argv
    sh("command -v conntrack >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack >/dev/null 2>&1",
       300)
    pb.setup_net()
    sh(f"ip addr add {ALT_C}/24 dev vbc0")
    # на новых veth IPv6 бывает выключен по умолчанию (net.ipv6.conf.default.disable_ipv6) — включаем явно
    sh("sysctl -qw net.ipv6.conf.vbc0.disable_ipv6=0")
    # keep_addr_on_down: проверка «после разрыва сети» выключает vbc1, а Linux при этом стирает адреса IPv6
    ns("sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.vbc1.disable_ipv6=0 net.ipv6.conf.lo.disable_ipv6=0 "
       "net.ipv6.conf.vbc1.keep_addr_on_down=1")
    sh(f"ip -6 addr add {V6_C}/64 dev vbc0 nodad")
    ns(f"ip -6 addr add {V6_CL}/64 dev vbc1 nodad")
    fw6 = sh("ip6tables -S INPUT 2>/dev/null | head -5").stdout.strip().replace("\n", " / ")
    sh("ip6tables -I INPUT -i vbc0 -j ACCEPT")  # только лаборатория: брандмауэр машины GitHub — не то, что проверяем
    time.sleep(1)
    p6 = ns(f"ping -6 -c1 -W2 {V6_C}")
    t6 = ns(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 6 -k https://[{V6_C}]:443/")
    print(f"[INFO] Брандмауэр IPv6 до лаборатории: {fw6[:200] or 'правил нет'}; TCP 443 по IPv6: "
          f"{t6.stdout.strip() or 'нет ответа'}", flush=True)
    print(f"[INFO] IPv6 в лаборатории: {'есть связь' if p6.returncode == 0 else 'нет связи — ' + (p6.stdout + p6.stderr).strip()[-160:]}"
          f"; на сервере: {sh('ip -6 -o addr show dev vbc0').stdout.strip()[:120] or 'адреса нет'}", flush=True)
    ns("sysctl -qw net.netfilter.nf_conntrack_acct=1")
    path = os.path.join(TMP, "censor-lab-web.py")
    with open(path, "w", encoding="utf-8") as f:
        f.write(LAB_WEB)
    web = subprocess.Popen(["ip", "netns", "exec", WNS, sys.executable, "-I", path, WEB_IP, str(WEB_PORT), str(ECHO_PORT)])
    time.sleep(1)
    vs = variants()
    bad = broken_variant(vs)
    netem = pb.netem_ok()
    procs: list[Variant] = []
    table: dict = {}
    try:
        if not vs:
            verdict("Варианты для проверки", False, "не поставился ни свой протокол, ни основной сервер")
            return 1
        port = 23100
        for v in vs + ([bad] if bad else []):
            if start_client(v, port):
                procs.append(v)
            else:
                verdict(f"{v.name}: клиент запускается", v.expect_dead, "ядро не приняло настройки")
            port += 1
        time.sleep(2)
        live = [v for v in procs if not v.expect_dead]
        profiles = ["clean", "tcp16k", "noudp", "ipban"] + ([] if quick else ["mobile", "burst"])
        if not netem and "mobile" in profiles:
            profiles.remove("mobile")
            verdict("Плохая мобильная сеть", True, "tc netem здесь недоступен — пропущено", info=True)
        for prof in profiles:
            title = CENSOR[prof][0]
            print(f"--- {title} ---", flush=True)
            if not censor(prof):
                verdict(f"Цензор «{title}» включается", prof == "burst", "nftables не принял правила", info=prof == "burst")
                continue
            if prof == "clean":
                for v in live:
                    r = measure(v)
                    r["udp"] = probe_udp(v.port)
                    table.setdefault(v.name, {})[prof] = r
                    verdict(f"{title}: {v.name} — данные туда и обратно (SHA-256)", r["works"],
                            f"скачивание {r['mbps']} Мбит/с" if r["works"] else f"пришло {r['dl_bytes']} байт")
                    verdict(f"{title}: {v.name} — UDP через VPN (звонки, игры)", r["udp"] >= 3, f"{r['udp']} из 5")
                if bad and bad.proc:
                    r = measure(bad, quick_fail=True)
                    verdict("Проверка проверки: сервер с неверным ключом не работает", not r["works"],
                            "лаборатория не видит поломку" if r["works"] else "")
                tcp_one = next((v for v in live if v.kind == "tcp"), None)
                udp_one = next((v for v in live if v.kind == "udp"), None)
                for v in [x for x in (tcp_one, udp_one) if x]:
                    if quick:
                        break
                    good, total = soak(v)
                    verdict(f"{title}: {v.name} — 60 секунд под нагрузкой", total and good >= total * 0.9,
                            f"{good} из {total} загрузок")
                    took = reconnect(v)
                    verdict(f"{title}: {v.name} — снова работает после разрыва сети", took is not None,
                            f"через {took:.1f} с" if took is not None else "не восстановился за 20 с")
            elif prof == "mobile":
                for v in live:
                    r = measure(v, slow=True)
                    table.setdefault(v.name, {})[prof] = r
                    verdict(f"{title}: {v.name} — работает", r["works"],
                            f"{r['mbps']} Мбит/с" if r["works"] else f"пришло {r['dl_bytes']} байт")
            elif prof in ("tcp16k", "noudp"):
                for v in live:
                    must_die = (v.kind == "tcp") if prof == "tcp16k" else (v.kind == "udp")
                    r = measure(v, quick_fail=must_die)
                    table.setdefault(v.name, {})[prof] = r
                    if must_die:
                        verdict(f"{title}: {v.name} — цензор его останавливает (проверка цензора)", not r["works"],
                                "цензор не сработал" if r["works"] else (
                                    "пинг при этом проходит — «пинг врёт»" if r["ping"] else ""))
                    else:
                        verdict(f"{title}: {v.name} — работает в обход помехи", r["works"],
                                f"{r['mbps']} Мбит/с" if r["works"] else f"пришло {r['dl_bytes']} байт")
            elif prof == "ipban":
                for v in live:
                    r = measure(v, quick_fail=True)
                    table.setdefault(v.name, {})[prof] = r
                    verdict(f"{title}: {v.name} — по основному адресу не работает (проверка цензора)", not r["works"],
                            "цензор не сработал" if r["works"] else "")
                alt_port = 23300
                for v in live:
                    alt = Variant(v.name + " (запасной адрес)", v.kind, v.link)
                    if not start_client(alt, alt_port, ALT_C):
                        alt_port += 1
                        continue
                    time.sleep(1.5)
                    r = measure(alt)
                    table.setdefault(v.name, {})["ipban-alt"] = r
                    verdict(f"{title}: {v.name} — по запасному адресу работает", r["works"],
                            "" if r["works"] else f"пришло {r['dl_bytes']} байт")
                    stop_client(alt)
                    alt_port += 1
                try:
                    dual = '"listen": "::"' in open("/usr/local/etc/xray/config.json", encoding="utf-8").read()
                except OSError:
                    dual = False
                if not dual:
                    verdict(f"{title}: вход по IPv6", True, "сервер без IPv6 (на машине нет IPv6) — пропущено", info=True)
                for v in [x for x in live if x.main and dual]:  # 1.38.3: запасной вход «· IPv6» — те же ключи
                    alt = Variant(v.name + " (IPv6)", v.kind, v.link)
                    if not start_client(alt, alt_port, V6_C):
                        alt_port += 1
                        continue
                    time.sleep(1.5)
                    r = measure(alt)
                    table.setdefault(v.name, {})["ipban-v6"] = r
                    verdict(f"{title}: {v.name} — по IPv6 работает (основной вход слушает и IPv6)", r["works"],
                            "" if r["works"] else f"пришло {r['dl_bytes']} байт, пинг {'есть' if r['ping'] else 'нет'}")
                    if not r["works"]:
                        try:
                            tail = open(os.path.join(TMP, f"censor-lab-{alt_port}.log"), encoding="utf-8").read()[-600:]
                        except OSError:
                            tail = ""
                        srv = sh("journalctl -u xray -n 8 --no-pager -o cat").stdout[-600:]
                        print("[INFO] клиент Xray: " + tail.replace("\n", " | ") + "\n[INFO] сервер Xray: "
                              + srv.replace("\n", " | "), flush=True)
                    stop_client(alt)
                    alt_port += 1
            elif prof == "burst":
                hits = []
                lock = threading.Lock()

                def one(v):
                    ok = probe_ping(v.port, 10)
                    with lock:
                        hits.append(ok)
                tcp = [v for v in live if v.kind == "tcp"]
                ts = [threading.Thread(target=one, args=(v,)) for v in tcp * 2]
                [t.start() for t in ts]
                [t.join() for t in ts]
                verdict(f"{title}: {len(ts)} подключений сразу", True,
                        f"ответили {sum(hits)} из {len(ts)}; сработала ли заморозка — видно по числу", info=True)
    finally:
        censor("clean")
        ns("nft delete table inet censor 2>/dev/null")
        for v in procs:
            stop_client(v)
        web.terminate()
        sh("systemctl stop vedomyj-proto")
        sh("ip6tables -D INPUT -i vbc0 -j ACCEPT")
        sh(f"ip netns del {CNS}; ip netns del {WNS}; ip link del vbc0; ip link del vbw0; ip route del {WEB_IP}/32")
    fails = [r for r in RESULTS if not r["ok"] and not r["info"]]
    lines = ["", "### Лаборатория с «цензором»", "",
             "| Вариант | " + " | ".join(CENSOR[p][0] for p in ("clean", "mobile", "tcp16k", "noudp", "ipban")) +
             " | запасной адрес |", "|" + "---|" * 7]

    def cell(r):
        if not r:
            return "—"
        return ("работает" + (f", {r['mbps']} Мбит/с" if r.get("mbps") else "")) if r["works"] else (
            "нет" + (" (пинг есть)" if r.get("ping") else ""))
    for name, cells in table.items():
        lines.append(f"| {name} | " + " | ".join(cell(cells.get(p)) for p in ("clean", "mobile", "tcp16k", "noudp", "ipban",
                                                                            "ipban-alt")) + " |")
    lines.append(f"\nИтог: {len(RESULTS) - len(fails)} из {len(RESULTS)} проверок без ошибок.")
    text = "\n".join(lines) + "\n"
    print(text, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    with open(os.path.join(ROOT, "censor-lab.json"), "w", encoding="utf-8") as f:
        json.dump({"results": RESULTS, "table": table}, f, ensure_ascii=False, indent=1)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
