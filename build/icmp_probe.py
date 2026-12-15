"""Опыт (для сведения): работает ли туннель через ICMP (Xray finalmask xicmp) в нашем ядре.

Сервер — в отдельном сетевом пространстве Linux, новые TCP и UDP к нему закрыты, проходит только ICMP.
Клиент — снаружи, VLESS → mKCP → xicmp. Через туннель качается файл с машины клиента (сервер ходит к ней по
TCP «наружу», это разрешено). Проверяется: с ответами ядра Linux на ping и без них, сырые сокеты у клиента.
Запуск: sudo python3 build/icmp_probe.py   (нужен /usr/local/bin/xray — его ставит server_check.py)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid as uuidmod
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

XRAY = "/usr/local/bin/xray"
ENV = dict(os.environ, XRAY_LOCATION_ASSET="/usr/local/share/xray")
NS, SRV_IP, CLI_IP = "icmps", "10.230.0.1", "10.230.0.2"
WEB_IP = "11.22.33.44"  # «интернет»: не частный адрес — к частным Xray 26 по умолчанию не пускает (finalrules)
BIG = 4 * 1024 * 1024
results: list[str] = []


def sh(cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def say(text: str) -> None:
    print(text, flush=True)
    results.append(text)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        size = BIG if self.path.startswith("/big") else 2
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        chunk = b"x" * 65536
        left = size
        while left > 0:
            n = min(left, len(chunk))
            self.wfile.write(chunk[:n])
            left -= n

    def log_message(self, *a):
        pass


def kcp(mtu: int) -> dict:
    return {"mtu": mtu, "tti": 20, "uplinkCapacity": 20, "downlinkCapacity": 100, "congestion": True,
            "readBufferSize": 4, "writeBufferSize": 4}


def mask(pw: str, dgram: bool = False) -> dict:
    x: dict = {"type": "xicmp", "settings": {"dgram": True} if dgram else {}}
    return {"udp": [{"type": "mkcp-legacy", "settings": {"header": "", "value": pw}}, x]}


def run(cfg: dict, name: str, ns: str = "") -> subprocess.Popen:
    path = os.path.join(tempfile.gettempdir(), f"icmp-{name}.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    t = subprocess.run([XRAY, "run", "-test", "-c", path], capture_output=True, text=True, env=ENV)
    if t.returncode != 0:
        say(f"[FAIL] {name}: ядро не приняло настройки: {(t.stdout + t.stderr).strip()[-400:]}")
    cmd = ([ "ip", "netns", "exec", ns] if ns else []) + [XRAY, "run", "-c", path]
    p = subprocess.Popen(cmd, stdout=open(f"/tmp/icmp-{name}.log", "w"), stderr=subprocess.STDOUT, env=ENV)
    time.sleep(1.5)
    return p


def fetch(port: int, path: str, timeout: int) -> tuple[str, float, int]:
    t0 = time.time()
    r = sh(f"curl -s -o /dev/null -w '%{{http_code}} %{{size_download}}' --max-time {timeout} "
           f"--socks5-hostname 127.0.0.1:{port} http://{WEB_IP}:8099{path}")
    parts = (r.stdout or "0 0").split()
    return parts[0], time.time() - t0, int(float(parts[1])) if len(parts) > 1 else 0


def case(title: str, uid: str, pw: str, mtu: int, port: int, dgram: bool = False, expect: bool = True) -> None:
    out = {"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": SRV_IP, "port": 4444,
            "users": [{"id": uid, "encryption": "none"}]}]},
            "streamSettings": {"network": "kcp", "kcpSettings": kcp(mtu), "finalmask": mask(pw, dgram)}}],
           "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}],
           "log": {"loglevel": "debug"}}
    p = run(out, f"client-{port}")
    dump = subprocess.Popen(["tcpdump", "-ni", "vic0", "-c", "12", "icmp"], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        code, sec, _ = fetch(port, "/small", 25 if expect else 10)
        if not expect:
            dump.terminate()
            say(f"[{'OK]  ' if code != '200' else 'FAIL]'} {title}: " + ("не открывается — так и надо" if code != "200"
                                                                        else "ОТКРЫЛАСЬ — чужой пароль принят!"))
            return
        if code != "200":
            say(f"[FAIL] {title}: страница не открылась (код {code}, {sec:.1f} с)")
            dump.terminate()
            print("--- tcpdump:\n" + (dump.communicate(timeout=5)[0] or "")[-2500:])
            print("--- client log:\n" + sh(f"grep -v 'Reading config' /tmp/icmp-client-{port}.log | tail -n 25").stdout)
            print("--- server log:\n" + sh("tail -n 25 /tmp/icmp-server-*.log").stdout)
            return
        dump.terminate()
        code, sec, size = fetch(port, "/big", 120)
        mbit = size * 8 / max(sec, 0.01) / 1e6
        say(f"[OK]   {title}: открывается; {size // 1024} КБ за {sec:.1f} с ≈ {mbit:.1f} Мбит/с (код {code})")
    finally:
        p.terminate()


def main() -> int:
    if os.geteuid() != 0:
        print("Нужен root")
        return 2
    if not os.path.exists(XRAY):
        print("Нет Xray — сначала server_check.py")
        return 2
    print(sh(f"{XRAY} version").stdout.splitlines()[0])
    sh(f"ip netns del {NS} 2>/dev/null; ip link del vic0 2>/dev/null")
    sh(f"ip netns add {NS}; ip link add vic0 type veth peer name vic1; ip link set vic1 netns {NS}; "
       f"ip addr add {CLI_IP}/24 dev vic0; ip link set vic0 up; "
       f"ip netns exec {NS} ip addr add {SRV_IP}/24 dev vic1; ip netns exec {NS} ip link set vic1 up; "
       f"ip netns exec {NS} ip link set lo up; ip addr add {WEB_IP}/32 dev vic0; "
       f"ip netns exec {NS} ip route add {WEB_IP}/32 via {CLI_IP}")
    # к серверу снаружи — только ICMP: новые TCP и UDP режутся (ответы на его собственные соединения проходят)
    sh(f"ip netns exec {NS} iptables -A INPUT -p tcp -m conntrack --ctstate NEW -j DROP; "
       f"ip netns exec {NS} iptables -A INPUT -p udp -j DROP")
    web = ThreadingHTTPServer((WEB_IP, 8099), Handler)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    uid, pw = str(uuidmod.uuid4()), uuidmod.uuid4().hex
    srv = {"inbounds": [{"port": 4444, "protocol": "vless", "settings": {"clients": [{"id": uid}], "decryption": "none"},
            "streamSettings": {"network": "kcp", "kcpSettings": kcp(1200), "finalmask": mask(pw)}}],
           "outbounds": [{"protocol": "freedom"}], "log": {"loglevel": "debug"}}
    r = sh(f"ip netns exec {NS} ping -c1 -W2 {CLI_IP}; ping -c1 -W2 {SRV_IP}")
    say(f"[i]    ping между машинами: {'есть' if r.returncode == 0 else 'нет'}")
    try:
        for ignore in (1, 0):
            sh(f"ip netns exec {NS} sysctl -w net.ipv4.icmp_echo_ignore_all={ignore}")
            s = run(srv, f"server-{ignore}", NS)
            try:
                tag = "ядро сервера не отвечает на ping" if ignore else "ядро сервера само отвечает на ping"
                case(f"ICMP-туннель, MTU 1200, {tag}", uid, pw, 1200, 22001 + ignore * 10)
                if ignore:
                    case(f"ICMP-туннель, MTU 500, {tag}", uid, pw, 500, 22002)
                    case(f"ICMP-туннель с чужим паролем, {tag}", uid, uuidmod.uuid4().hex, 1200, 22003, expect=False)
                    case("ICMP-туннель, клиент без сырых сокетов (dgram, как без прав)", uid, pw, 1200, 22004, dgram=True)
            finally:
                s.terminate()
                time.sleep(0.5)
                print(sh(f"tail -n 8 /tmp/icmp-server-{ignore}.log").stdout)
        # открыт ли сервер чужим: на ping (без туннеля) он не отвечает
        sh(f"ip netns exec {NS} sysctl -w net.ipv4.icmp_echo_ignore_all=1")
        s = run(srv, "server-ping", NS)
        r = sh(f"ping -c2 -W2 {SRV_IP}")
        say(f"[i]    обычный ping к серверу с туннелем: {'отвечает' if r.returncode == 0 else 'не отвечает'}")
        s.terminate()
    finally:
        web.shutdown()
        sh(f"ip netns del {NS}; ip link del vic0 2>/dev/null; ip addr del {WEB_IP}/32 dev lo 2>/dev/null")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("### Опыт: ICMP-туннель (xicmp)\n\n" + "\n".join(f"- {x}" for x in results) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
