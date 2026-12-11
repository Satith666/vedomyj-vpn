"""Замер скорости своего протокола (для GitHub, Ubuntu, sudo; после build/server_check.py — Xray уже стоит).

Три сети на одной машине: «клиент» (своё сетевое пространство), «сервер» (сама машина) и «интернет» (ещё одно
пространство с обычным, не локальным адресом и своим файлом — сервер не ходит к локальным адресам, и замер не
зависит от скорости чужих сайтов). На сети клиента по очереди включаются помехи (задержка и потери, tc netem):
чистая сеть, дальний сервер, мобильный интернет. Для каждого варианта — скачивание и отдача.

Только для сведения: ошибок не бывает, итог — таблица (и в сводку GitHub). Сравнивать версии — по этой таблице.

Запуск: sudo python3 build/proto_bench.py [--quick]
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pult import dialect, links, vps  # noqa: E402

XRAY = "/usr/local/bin/xray"
ENV = dict(os.environ, XRAY_LOCATION_ASSET="/usr/local/share/xray")
CNS, HOST_C, NS_C = "benchc", "10.231.0.1", "10.231.0.2"      # клиент
WNS, HOST_W, NS_W = "benchw", "10.232.0.1", "10.232.0.2"      # «интернет»
WEB_IP, WEB_PORT = "11.22.33.44", 8080   # не локальный адрес (иначе сервер его не пустит — geoip:private)
DL_BYTES, UL_BYTES = 30_000_000, 8_000_000
DL_TIME, UL_TIME = 25, 20                # дольше не ждём: скорость считается и по недокачанному
# Разброс задержки не задаём: netem с разбросом переставляет пакеты местами чаще, чем настоящая сеть, и QUIC
# принимает это за потери (1.36: 11 Мбит/с вместо ~100 у остальных) — замер был бы про стенд, а не про протокол.
PROFILES = [  # (название, задержка в одну сторону мс, разброс мс, потери % в одну сторону)
    ("чистая сеть", 0, 0, 0.0),
    ("дальний сервер: 80 мс, потери 0,5 %", 40, 0, 0.5),
    ("мобильный: 120 мс, потери 2 %", 60, 0, 2.0),
]

WEB_SERVER = r'''
import http.server, os, socketserver, sys
BLOCK = os.urandom(1 << 20)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path.startswith("/ping"):
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        n = int(self.path.split("n=")[1]) if "n=" in self.path else 1 << 20
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        try:
            while n > 0:
                part = BLOCK[:min(n, len(BLOCK))]
                self.wfile.write(part)
                n -= len(part)
        except OSError:
            pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            while n > 0:
                got = self.rfile.read(min(n, 1 << 16))
                if not got:
                    break
                n -= len(got)
        except OSError:
            pass
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
    do_PUT = do_POST
    def log_message(self, *a):
        pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
'''


def sh(cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)


def setup_net() -> None:
    sh(f"ip netns del {CNS} 2>/dev/null; ip netns del {WNS} 2>/dev/null; ip link del vbc0 2>/dev/null; ip link del vbw0 2>/dev/null")
    sh(f"ip netns add {CNS}; ip link add vbc0 type veth peer name vbc1; ip link set vbc1 netns {CNS}; "
       f"ip addr add {HOST_C}/24 dev vbc0; ip link set vbc0 up; "
       f"ip netns exec {CNS} ip addr add {NS_C}/24 dev vbc1; ip netns exec {CNS} ip link set vbc1 up; "
       f"ip netns exec {CNS} ip link set lo up")
    sh(f"ip netns add {WNS}; ip link add vbw0 type veth peer name vbw1; ip link set vbw1 netns {WNS}; "
       f"ip addr add {HOST_W}/24 dev vbw0; ip link set vbw0 up; "
       f"ip netns exec {WNS} ip addr add {NS_W}/24 dev vbw1; ip netns exec {WNS} ip addr add {WEB_IP}/32 dev vbw1; "
       f"ip netns exec {WNS} ip link set vbw1 up; ip netns exec {WNS} ip link set lo up; "
       f"ip netns exec {WNS} ip route add default via {HOST_W}; ip route add {WEB_IP}/32 via {NS_W}")


def netem_ok() -> bool:
    if sh("modprobe sch_netem").returncode != 0:
        sh(f"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq linux-modules-extra-$(uname -r) >/dev/null 2>&1", 300)
    return sh("modprobe sch_netem").returncode == 0


def set_profile(delay: int, jitter: int, loss: float) -> None:
    for dev, pre in (("vbc0", ""), ("vbc1", f"ip netns exec {CNS} ")):
        sh(f"{pre}tc qdisc del dev {dev} root 2>/dev/null")
        if delay or loss:
            j = f" {jitter}ms distribution normal" if jitter else ""
            sh(f"{pre}tc qdisc add dev {dev} root netem limit 20000 delay {delay}ms{j} loss {loss}%")


def start_web() -> subprocess.Popen:
    path = os.path.join(tempfile.gettempdir(), "proto-bench-web.py")
    with open(path, "w", encoding="utf-8") as f:
        f.write(WEB_SERVER)
    p = subprocess.Popen(["ip", "netns", "exec", WNS, sys.executable, path, WEB_IP, str(WEB_PORT)])
    time.sleep(1)
    return p


def ns_client(link: str, port: int, name: str) -> subprocess.Popen | None:
    srv = links.parse_link(link)
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "http", "settings": {}}],
           "outbounds": [dict(srv.outbound, tag="proxy")]}
    path = os.path.join(tempfile.gettempdir(), f"proto-bench-{port}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    test = subprocess.run([XRAY, "run", "-test", "-c", path], capture_output=True, text=True, env=ENV)
    if test.returncode != 0:
        print(f"[INFO] {name}: ядро не принимает настройки — {(test.stdout + test.stderr).strip()[-200:]}", flush=True)
        return None
    p = subprocess.Popen(["ip", "netns", "exec", CNS, XRAY, "run", "-c", path], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=ENV)
    time.sleep(2)
    return p


def curl(port: int, up: bool) -> float:
    """Мбит/с через клиента (0 — не прошло). Скорость — по тому, что успело пройти."""
    url = f"http://{WEB_IP}:{WEB_PORT}/"
    if up:
        cmd = (f"head -c {UL_BYTES} /dev/urandom > /tmp/proto-bench-up.bin; ip netns exec {CNS} curl -s -o /dev/null "
               f"-w '%{{size_upload}} %{{time_total}}' --max-time {UL_TIME} -x http://127.0.0.1:{port} "
               f"--data-binary @/tmp/proto-bench-up.bin -H 'Content-Type: application/octet-stream' '{url}up'")
    else:
        cmd = (f"ip netns exec {CNS} curl -s -o /dev/null -w '%{{size_download}} %{{time_total}}' "
               f"--max-time {DL_TIME} -x http://127.0.0.1:{port} '{url}dl?n={DL_BYTES}'")
    r = sh(cmd, timeout=max(DL_TIME, UL_TIME) + 30)
    try:
        size, sec = r.stdout.split()[:2]
        size, sec = float(size), float(sec)
    except ValueError:
        return 0.0
    return size * 8 / sec / 1e6 if sec > 0 and size > 0 else 0.0


def ping(port: int) -> float:
    """Пинг, как его меряет программа: запросы по уже открытому соединению (через клиента), медиана, мс (0 — не прошло).
    Первый запрос (с открытием соединения) не считается."""
    url = f"http://{WEB_IP}:{WEB_PORT}/ping"
    reqs = " ".join(f"-o /dev/null {url}" for _ in range(6))
    r = sh(f"ip netns exec {CNS} curl -s -x http://127.0.0.1:{port} --max-time 20 {reqs} -w '%{{time_total}}\\n'",
           timeout=40)
    vals = []
    for ln in r.stdout.split():
        try:
            vals.append(float(ln) * 1000)
        except ValueError:
            pass
    vals = sorted(vals[1:])
    return vals[len(vals) // 2] if vals else 0.0


def main_links() -> list[tuple[str, str]]:
    """Ссылки основного сервера (Reality TCP и XHTTP) — по его настройкам: для сравнения."""
    try:
        cfg = json.load(open("/usr/local/etc/xray/config.json", encoding="utf-8"))
        ib = {x["tag"]: x for x in cfg["inbounds"]}
        rs = ib["reality"]["streamSettings"]["realitySettings"]
        uid = ib["reality"]["settings"]["clients"][0]["id"]
        keys = subprocess.run([XRAY, "x25519", "-i", rs["privateKey"]], capture_output=True, text=True).stdout
        pub = next(ln.split(":", 1)[1].strip() for ln in keys.splitlines()
                   if ("public" in ln.lower() or "password" in ln.lower()) and "private" not in ln.lower())
        xpath = ib["xhttp"]["streamSettings"]["xhttpSettings"]["path"].lstrip("/")
        lst = vps.make_links(HOST_C, f"{uid}|{pub}|{rs['shortIds'][0]}|{xpath}", "CI", rs["serverNames"][0])
    except Exception as exc:  # noqa: BLE001
        print(f"[INFO] Основной сервер для сравнения не найден: {exc}", flush=True)
        return []
    sh("systemctl start xray")
    return [("Reality TCP (для сравнения)", lst[0]), ("Reality XHTTP (для сравнения)", lst[1])]


def proto_links() -> list[tuple[str, str]]:
    uid = subprocess.run([XRAY, "uuid"], capture_output=True, text=True).stdout.strip()
    dial, pw = dialect.make(), vps.xdns_password()
    out = subprocess.run(["bash", "-s"], input=vps.proto_script(dial, uid, pw, iface="vbc0"), capture_output=True,
                         text=True, timeout=600)
    res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
    if not res:
        print("[INFO] Свой протокол не поставился — " + out.stdout[-300:], flush=True)
        return []
    r = vps.parse_proto_result(res)
    names = {"tcp": "Свой TCP", "http": "Свой HTTP", "udp": "Свой UDP (прыжки)", "https": "Свой HTTPS (1.36)",
             "quic": "Свой QUIC (1.36)"}
    out = []
    for kind, link in vps.make_proto_links(HOST_C, r, uid, dial, pw, "CI"):
        out.append((names.get(kind, "Свой " + kind), link))
    return out


def main() -> int:
    if os.geteuid() != 0:
        print("Нужен root: sudo python3 build/proto_bench.py")
        return 2
    quick = "--quick" in sys.argv
    setup_net()
    web = start_web()
    variants = proto_links() + main_links()
    profiles = PROFILES[:1] if quick else PROFILES
    if not netem_ok():
        print("[INFO] Помехи сети (tc netem) здесь недоступны — только чистая сеть", flush=True)
        profiles = PROFILES[:1]
    procs, ports = [], {}
    for i, (name, link) in enumerate(variants):
        p = ns_client(link, 22100 + i, name)
        if p:
            procs.append(p)
            ports[name] = 22100 + i
    table: dict = {}
    try:
        for pname, delay, jitter, loss in profiles:
            set_profile(delay, jitter, loss)
            print(f"--- {pname} ---", flush=True)
            for name, port in ports.items():
                pg = ping(port)
                dl, ul = curl(port, False), curl(port, True)
                table.setdefault(name, {})[pname] = (dl, ul, pg)
                print(f"[INFO] {name}: пинг {pg:.0f} мс, скачивание {dl:.1f} Мбит/с, отдача {ul:.1f} Мбит/с", flush=True)
    finally:
        set_profile(0, 0, 0)
        for p in procs:
            p.terminate()
        web.terminate()
        sh("systemctl stop vedomyj-proto")
        sh(f"ip netns del {CNS}; ip netns del {WNS}; ip link del vbc0; ip link del vbw0; ip route del {WEB_IP}/32")
    head = "| Вариант | " + " | ".join(p[0] for p in profiles) + " |"
    lines = ["", "### Скорость своего протокола (Мбит/с, скачивание / отдача; пинг через открытое соединение, мс)", "", head,
             "|" + "---|" * (len(profiles) + 1)]
    for name, cells in table.items():
        lines.append(f"| {name} | " + " | ".join(
            (f"{cells[p[0]][0]:.1f} / {cells[p[0]][1]:.1f}; {cells[p[0]][2]:.0f} мс" if p[0] in cells else "—") for p in profiles) + " |")
    text = "\n".join(lines) + "\n"
    print(text, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    with open(os.path.join(ROOT, "proto-bench.json"), "w", encoding="utf-8") as f:
        json.dump(table, f, ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
