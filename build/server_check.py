"""Свой сервер по-настоящему (для GitHub, Ubuntu, sudo): скрипт мастера ставит Xray на эту машину, программа
подключается по своим ссылкам; потом рядом запускается мост (настройки — те же, что пишет скрипт моста) и
подключение идёт через него на «основной» сервер. Печатает [OK]/[FAIL] и выходит с ошибкой, если что-то не так.

Запуск: sudo python3 build/server_check.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import re
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pult import links, vps  # noqa: E402

XRAY = "/usr/local/bin/xray"
ENV = dict(os.environ, XRAY_LOCATION_ASSET="/usr/local/share/xray")
URL = "https://www.gstatic.com/generate_204"
fails: list[str] = []


def ok(cond: bool, title: str, detail: str = "") -> None:
    print(("[OK]   " if cond else "[FAIL] ") + title + (f" — {detail}" if detail else ""), flush=True)
    if not cond:
        fails.append(title)


def _has_ipv6() -> bool:
    """Есть ли IPv6 у ядра. Размер файлов /proc всегда 0 — поэтому читаем содержимое."""
    try:
        with open("/proc/net/if_inet6", encoding="ascii", errors="ignore") as f:
            return bool(f.read().strip())
    except OSError:
        return False


def via_proxy(port: int, url: str = URL, timeout: float = 15.0, tries: int = 3) -> int:
    """Код ответа через прокси клиента; 0 — соединиться не удалось. Только на 0 — ещё попытки через 2 с: сразу после
    запуска клиента или перезапуска сервера порт иногда ещё не слушает (на GitHub из-за этого случайно краснели
    «мост по TCP» и «прежняя ссылка после обновления»). Настоящий ответ сервера, любой код, — без повторов."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}",
                                                                      "https": f"http://127.0.0.1:{port}"}))
    for attempt in range(max(1, tries)):
        try:
            with opener.open(url, timeout=timeout) as r:
                return r.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except OSError:
            if attempt + 1 < tries:
                time.sleep(2)
    return 0


def run_xray(cfg: dict, name: str) -> subprocess.Popen:
    path = os.path.join(tempfile.gettempdir(), f"server-check-{name}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    test = subprocess.run([XRAY, "run", "-test", "-c", path], capture_output=True, text=True, env=ENV)
    ok(test.returncode == 0, f"Xray принимает настройки: {name}", (test.stdout + test.stderr).strip()[-300:] if test.returncode else "")
    proc = subprocess.Popen([XRAY, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV)
    time.sleep(2)
    return proc


def client(link: str, port: int, name: str) -> subprocess.Popen:
    srv = links.parse_link(link)
    ob = dict(srv.outbound, tag="proxy")
    return run_xray({"log": {"loglevel": "warning"},
                     "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "http", "settings": {}}],
                     "outbounds": [ob, {"tag": "direct", "protocol": "freedom"}],
                     "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "proxy"}]}}, name)


def sh(cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=120)


def awg_client(idx: int, conf: str) -> bool:
    """Устройство в отдельном сетевом пространстве (как другой компьютер): туннель и ping сервера AmneziaWG."""
    ns, net = f"awgc{idx}", f"10.20{idx}.0"
    sh(f"ip netns add {ns}; ip link add vh{idx} type veth peer name vc{idx}; ip link set vc{idx} netns {ns}; "
       f"ip addr add {net}.1/24 dev vh{idx}; ip link set vh{idx} up; "
       f"ip netns exec {ns} ip addr add {net}.2/24 dev vc{idx}; ip netns exec {ns} ip link set vc{idx} up; "
       f"ip netns exec {ns} ip link set lo up")
    conf = conf.replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 10.66.66.1/32")
    conf = "\n".join(ln for ln in conf.splitlines() if not ln.startswith("DNS ="))
    conf = __import__("re").sub(r"Endpoint = [^\n]+:", f"Endpoint = {net}.1:", conf)
    path = f"/tmp/{ns}.conf"
    with open(path, "w") as f:
        f.write(conf + "\n")
    os.chmod(path, 0o600)
    up = sh(f"ip netns exec {ns} awg-quick up {path}")
    if up.returncode:
        print(up.stdout[-500:], up.stderr[-500:])
    ping = sh(f"ip netns exec {ns} ping -c 3 -W 3 10.66.66.1")
    return ping.returncode == 0


def awg_check() -> None:
    """AmneziaWG 2.0: скрипт программы ставит его на эту машину, два устройства (компьютер и «роутер»)
    подключаются со своими ключами и видят сервер через туннель."""
    from pult import warp
    params = vps.awg_params()
    priv, pub = warp.keypair()
    out = subprocess.run(["bash", "-s"], input=vps.awg_script(pub, 45123, params), capture_output=True, text=True,
                         timeout=1500)
    res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
    err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
    ok(bool(res), "AmneziaWG установлен скриптом программы", vps.ERRORS.get(err, err) or out.stderr[-300:])
    if not res:
        print(f"       ядро: {os.uname().release}, шаг: {err or '?'}")
        for ln in out.stdout.splitlines():
            if ln.startswith("PULT_LOG:"):
                print("       | " + ln[9:][:200])
        return
    spub, port, n = vps.parse_awg_result(res)
    gen = vps.awg_result_gen(res)  # 1.39.1: как в программе — сервер без 3.1 сам остался на 2.0
    if gen < 3:
        params.pop("HeaderProtectionKey", None)
    ver = "3.1" if gen >= 3 else "2.0"
    print(f"[INFO] AmneziaWG на этом сервере: {ver}"
          + (" (модуль или утилиты из репозитория Amnezia ещё без 3.1 — откат сработал)" if gen < 3 else ""))
    conf = vps.awg_client_conf("203.0.113.1", port, spub, priv, n, params, warp.DNS_YANDEX_I1)
    ok(awg_client(1, conf), f"Устройство 1 (этот компьютер) видит сервер через AmneziaWG {ver}")
    priv2, pub2 = warp.keypair()
    out = subprocess.run(["bash", "-s"], input=vps.awg_peer_script(pub2), capture_output=True, text=True, timeout=120)
    res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
    ok(bool(res), "Устройство для роутера добавлено на сервер", out.stdout[-300:])
    if res:
        spub2, port2, n2 = vps.parse_awg_result(res)
        conf2 = vps.awg_client_conf("203.0.113.1", port2, spub2, priv2, n2, params, warp.DNS_YANDEX_I1)
        ok(spub2 == spub and n2 == 3 and awg_client(2, conf2), "Устройство 2 («роутер») видит сервер со своим ключом", f"адрес {n2}")
    show = sh("awg show awg0")
    ok("peer:" in show.stdout and show.stdout.count("peer:") == 2, "На сервере два устройства", str(show.stdout.count("peer:")))


XDNS_DOMAIN = "t.vedomyj.test"
UNBOUND_CONF = """server:
  interface: 127.0.0.1
  port: 5454
  do-ip6: no
  access-control: 127.0.0.0/8 allow
  do-not-query-localhost: no
  module-config: "iterator"
  qname-minimisation: no
  username: ""
  chroot: ""
  directory: "/etc/unbound"
  pidfile: ""
  use-syslog: no
  verbosity: 2
  local-zone: "test." nodefault
  domain-insecure: "vedomyj.test"
stub-zone:
  name: "t.vedomyj.test"
  stub-addr: 127.0.0.1@5300
"""


BIG_URLS = ("https://proof.ovh.net/files/1Mb.dat", "https://speed.cloudflare.com/__down?bytes=1000000")


def fetch(port: int, url: str, timeout: float = 120.0, limit: int = 0) -> tuple[int, int, float]:
    """Скачать через прокси: (код ответа, байт, секунд). limit — сколько байт прочитать (0 — всё)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}",
                                                                      "https": f"http://127.0.0.1:{port}"}))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0 Safari/537.36"})
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, len(r.read(limit) if limit else r.read()), time.time() - t0
    except urllib.error.HTTPError as exc:
        return exc.code, 0, time.time() - t0
    except OSError:
        return 0, 0, time.time() - t0


def xdns_client_cfg(link: str, port: int) -> dict:
    srv = links.parse_link(link)
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "http", "settings": {}}],
            "outbounds": [dict(srv.outbound, tag="proxy"), {"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "proxy"}]}}


def speed(port: int, what: str, strict: bool = True) -> None:
    """200 КБ через туннель (первый из файлов для замера, что ответил) и скорость.
    strict=False — путь «на грани» (строгий DNS-посредник): пишем для сведения, проверку не валим."""
    for url in BIG_URLS:
        code, n, sec = fetch(port, url, timeout=240, limit=200000)
        if code == 200:
            break
    good = code == 200 and n == 200000
    detail = f"ответ {code}, {n} байт за {sec:.1f} с ≈ {n * 8 / max(sec, 0.01) / 1000:.0f} кбит/с"
    if strict or good:
        ok(good, f"DNS-туннель: скачивание 200 КБ {what}", detail)
    else:
        print(f"[INFO] DNS-туннель: скачивание 200 КБ {what} — {detail}", flush=True)


def xdns_diag(port: int, ub: subprocess.Popen) -> None:
    """Почему не прошло через посредника: прямой запрос к службе туннеля и через unbound (флаги, время)."""
    sh("command -v dig >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsutils >/dev/null 2>&1")
    for where in (f"@127.0.0.1 -p {port}", "@127.0.0.1 -p 5454"):
        r = sh(f"dig +tries=1 +time=6 {where} TXT aaaaaaaaaaaaaaaa.{XDNS_DOMAIN}")
        keep = [ln for ln in r.stdout.splitlines() if "status:" in ln or "flags:" in ln or "Query time" in ln
                or "timed out" in ln or "WARNING" in ln]
        print(f"       dig {where}: " + (" / ".join(keep) or r.stdout[-200:] or r.stderr[-200:]))
    try:
        ub.terminate()
        err = ub.communicate(timeout=5)[1] or ""
    except Exception:  # noqa: BLE001
        err = ""
    for ln in err.splitlines()[-15:]:
        print("       | " + ln[:220])


def xdns_check() -> None:
    """1.25: DNS-туннель (Xray XDNS). Скрипт программы ставит отдельную службу; клиент по ссылке программы
    подключается напрямую, через DNS-сервер-посредник (unbound — как DNS провайдера или Яндекса)
    и из отдельного сетевого пространства на порт 53 (перенаправление на 5300)."""
    ver = subprocess.run([XRAY, "version"], capture_output=True, text=True).stdout.splitlines()[:1]
    print(f"Ядро Xray на сервере: {ver[0] if ver else '?'}")
    sh("ip netns add xdnsc; ip link add vdx0 type veth peer name vdx1; ip link set vdx1 netns xdnsc; "
       "ip addr add 10.210.0.1/24 dev vdx0; ip link set vdx0 up; "
       "ip netns exec xdnsc ip addr add 10.210.0.2/24 dev vdx1; ip netns exec xdnsc ip link set vdx1 up; "
       "ip netns exec xdnsc ip link set lo up")
    uuid = subprocess.run([XRAY, "uuid"], capture_output=True, text=True).stdout.strip()
    pw = vps.xdns_password()
    out = subprocess.run(["bash", "-s"], input=vps.xdns_script(XDNS_DOMAIN, uuid, pw, iface="vdx0"),
                         capture_output=True, text=True, timeout=600)
    res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
    err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
    ok(bool(res), "DNS-туннель установлен скриптом программы", vps.ERRORS.get(err, err) or out.stderr[-300:])
    if not res:
        print(sh("cat /tmp/pult-xdns-test.log; journalctl -u vedomyj-xdns -n 30 --no-pager").stdout[-1500:])
        return
    port, have, enc = vps.parse_xdns_result(res)
    ok(port == vps.XDNS_PORT, "Ответ скрипта понятен программе", f"{port}|{have}|{enc[:34]}…")
    conf = sh("cat /usr/local/etc/xray-xdns/config.json").stdout
    ok("__DEC__" not in conf and '"decryption":"mlkem768x25519plus.' in conf and enc not in conf,
       "Ключ шифрования VLESS создан на сервере: закрытая часть там, программе — только открытая")
    rule = sh(f"iptables -t nat -C PREROUTING -i vdx0 -p udp --dport 53 -j REDIRECT --to-ports {port}")
    ok(rule.returncode == 0, "Порт 53 перенаправлен на DNS-туннель (только на основном интерфейсе)")
    secret = sh("stat -c '%a %U' /usr/local/etc/xray-xdns/config.json").stdout.strip()
    ok(secret == "640 root", "Настройки туннеля (пароль) закрыты от чужих глаз на сервере", secret)
    procs = []
    try:
        # а) напрямую на службу
        link = vps.make_xdns_link(XDNS_DOMAIN, uuid, pw, enc, "CI", resolvers=(f"127.0.0.1:{port}",))
        procs.append(run_xray(xdns_client_cfg(link, 21800), "DNS-туннель напрямую"))
        code, n, sec = fetch(21800, URL)
        ok(code == 204, "DNS-туннель: сайт открывается (напрямую на сервер)", f"ответ {code}, {sec:.1f} с")
        if code == 204:
            speed(21800, "напрямую на сервер")
        # б) через DNS-сервер-посредник: обычные DNS-запросы к своему домену, как в жизни
        sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unbound >/dev/null 2>&1; systemctl stop unbound >/dev/null 2>&1")
        with open("/etc/unbound/vedomyj-ci.conf", "w") as f:  # AppArmor не даёт unbound читать /tmp
            f.write(UNBOUND_CONF)
        ub = subprocess.Popen(["unbound", "-d", "-c", "/etc/unbound/vedomyj-ci.conf"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, text=True)
        procs.append(ub)
        time.sleep(2)
        link = vps.make_xdns_link(XDNS_DOMAIN, uuid, pw, enc, "CI", resolvers=("127.0.0.1:5454",), address="77.88.8.8")
        procs.append(run_xray(xdns_client_cfg(link, 21801), "DNS-туннель через DNS-посредник"))
        code, n, sec = fetch(21801, URL)
        # строгий рекурсивный DNS (unbound) с обычными настройками: известное ограничение — пишем, но не валим проверку
        print(("[OK]   " if code == 204 else "[INFO] ") + "DNS-туннель через строгий рекурсивный DNS (unbound, обычные настройки)"
              + f" — ответ {code}, {sec:.1f} с", flush=True)
        if code == 204:
            speed(21801, "через посредник (unbound)", strict=False)
        else:
            xdns_diag(port, ub)
        # тот же unbound, но ждёт ответа дольше (так ведут себя крупные публичные DNS): проверяем догадку про ожидание
        with open("/etc/unbound/vedomyj-ci2.conf", "w") as f:
            f.write(UNBOUND_CONF.replace("port: 5454", "port: 5456").replace("  verbosity: 2\n", "  verbosity: 1\n"
                    "  infra-cache-min-rtt: 3000\n  unknown-server-time-limit: 3000\n  infra-keep-probing: yes\n"
                    "  num-queries-per-thread: 4096\n"))
        ub2 = subprocess.Popen(["unbound", "-d", "-c", "/etc/unbound/vedomyj-ci2.conf"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, text=True)
        procs.append(ub2)
        time.sleep(2)
        link = vps.make_xdns_link(XDNS_DOMAIN, uuid, pw, enc, "CI", resolvers=("127.0.0.1:5456",), address="77.88.8.8")
        procs.append(run_xray(xdns_client_cfg(link, 21805), "DNS-туннель через unbound с долгим ожиданием"))
        code, n, sec = fetch(21805, URL)
        print(("[OK]   " if code == 204 else "[INFO] ") + "DNS-туннель через unbound с долгим ожиданием ответа"
              + f" — ответ {code}, {sec:.1f} с", flush=True)
        if code == 204:
            speed(21805, "через unbound с долгим ожиданием", strict=False)
        # б2) посредник-пересыльщик (dnsmasq): так устроен DNS многих провайдеров и роутеров
        sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsmasq-base >/dev/null 2>&1")
        dm = subprocess.Popen(["dnsmasq", "-k", "-p", "5455", "--listen-address=127.0.0.1", "--bind-interfaces",
                               "--no-resolv", "--no-hosts", f"--server=/{XDNS_DOMAIN}/127.0.0.1#{port}", "--cache-size=0"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        procs.append(dm)
        time.sleep(1)
        link = vps.make_xdns_link(XDNS_DOMAIN, uuid, pw, enc, "CI", resolvers=("127.0.0.1:5455",), address="77.88.8.8")
        procs.append(run_xray(xdns_client_cfg(link, 21804), "DNS-туннель через dnsmasq"))
        code, n, sec = fetch(21804, URL)
        ok(code == 204, "DNS-туннель: сайт открывается через DNS-пересыльщик (dnsmasq)", f"ответ {code}, {sec:.1f} с")
        if code == 204:
            speed(21804, "через пересыльщик (dnsmasq)")
        # в) «другой компьютер»: запросы на порт 53 сервера (перенаправление iptables на службу)
        link = vps.make_xdns_link(XDNS_DOMAIN, uuid, pw, enc, "CI", resolvers=("10.210.0.1:53",))
        path = os.path.join(tempfile.gettempdir(), "server-check-xdns-ns.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(xdns_client_cfg(link, 21802), f)
        nsx = subprocess.Popen(["ip", "netns", "exec", "xdnsc", XRAY, "run", "-c", path],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV)
        procs.append(nsx)
        time.sleep(2)
        r = sh("ip netns exec xdnsc curl -s -o /dev/null -w '%{http_code}' --max-time 90 "
               f"-x http://127.0.0.1:21802 {URL}")
        ok(r.stdout.strip() == "204", "DNS-туннель: с другого компьютера через порт 53 сервера", f"ответ {r.stdout.strip() or r.stderr[-200:]}")
        # г) без пароля шифрования сервер не отвечает (чужой не воспользуется туннелем)
        bad = vps.make_xdns_link(XDNS_DOMAIN, uuid, vps.xdns_password(), enc, "CI", resolvers=(f"127.0.0.1:{port}",))
        procs.append(run_xray(xdns_client_cfg(bad, 21803), "DNS-туннель с чужим паролем"))
        code, n, sec = fetch(21803, URL, timeout=20)
        ok(code != 204, "DNS-туннель с чужим паролем не работает", f"ответ {code}")
    finally:
        for p in procs:
            p.terminate()
    stop = sh("systemctl stop vedomyj-xdns; "
              f"iptables -t nat -C PREROUTING -i vdx0 -p udp --dport 53 -j REDIRECT --to-ports {port}")
    ok(stop.returncode != 0, "Остановка туннеля убирает перенаправление порта 53")


def icmp_check() -> None:
    """1.37: ICMP-туннель — скрипт мастера ставит службу на эту машину; клиент — «другой компьютер» (сетевое
    пространство), к серверу от него новые TCP и UDP закрыты, проходит только ICMP."""
    sh("ip netns del icmpc 2>/dev/null; ip link del vic0 2>/dev/null")
    sh("ip netns add icmpc; ip link add vic0 type veth peer name vic1; ip link set vic1 netns icmpc; "
       "ip addr add 10.231.0.1/24 dev vic0; ip link set vic0 up; "
       "ip netns exec icmpc ip addr add 10.231.0.2/24 dev vic1; ip netns exec icmpc ip link set vic1 up; "
       "ip netns exec icmpc ip link set lo up")
    rules = ["INPUT -i vic0 -p tcp -m conntrack --ctstate NEW -j DROP", "INPUT -i vic0 -p udp -j DROP"]
    for r in rules:
        sh(f"iptables -I {r}")
    uuid = subprocess.run([XRAY, "uuid"], capture_output=True, text=True).stdout.strip()
    pw = vps.xdns_password()
    procs = []
    try:
        before = sh("ip netns exec icmpc ping -c1 -W2 10.231.0.1").returncode == 0
        out = subprocess.run(["bash", "-s"], input=vps.icmp_script(uuid, pw), capture_output=True, text=True, timeout=900)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        ok(bool(res), "ICMP-туннель: скрипт мастера поставил службу", err or out.stderr[-300:])
        if not res:
            print(sh("cat /tmp/pult-icmp-test.log; journalctl -u vedomyj-icmp -n 30 --no-pager").stdout[-1500:])
            return
        _port, have, enc = vps.parse_icmp_result(res)
        perm = sh("stat -c '%a %U' /usr/local/etc/xray-icmp/config.json").stdout.strip()
        ok(perm == "640 root", "ICMP-туннель: настройки с паролем закрыты от чужих", perm)
        udp = sh("ss -Hlun | awk '{print $4}' | grep ':5301$'").stdout.strip()
        ok(not udp or udp.startswith("127.0.0.1:"), "ICMP-туннель: снаружи нет открытого порта UDP (только ping)",
           udp or "порт UDP не открыт вовсе")
        after = sh("ip netns exec icmpc ping -c2 -W2 10.231.0.1").returncode == 0
        ok(before and not after, "ICMP-туннель: пока он работает, сервер не отвечает на обычный ping",
           f"до: {'да' if before else 'нет'}, после: {'да' if after else 'нет'}")
        link = vps.make_icmp_link("10.231.0.1", uuid, pw, enc, "CI")
        path = os.path.join(tempfile.gettempdir(), "server-check-icmp.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(xdns_client_cfg(link, 21810), f)
        procs.append(subprocess.Popen(["ip", "netns", "exec", "icmpc", XRAY, "run", "-c", path],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV))
        time.sleep(2)
        r = sh("ip netns exec icmpc curl -s -o /dev/null -w '%{http_code}' --max-time 60 "
               f"-x http://127.0.0.1:21810 {URL}")
        ok(r.stdout.strip() == "204", "ICMP-туннель: сайт открывается с «другого компьютера», к которому закрыты TCP и UDP",
           f"ответ {r.stdout.strip() or r.stderr[-200:]}")
        r = sh("ip netns exec icmpc curl -s -o /dev/null -w '%{http_code} %{size_download} %{time_total}' --max-time 60 "
               "-x http://127.0.0.1:21810 https://speed.cloudflare.com/__down?bytes=5000000")
        parts = (r.stdout or "0 0 1").split()
        if parts[0] == "200":
            print(f"       | скорость ICMP-туннеля: {int(float(parts[1])) * 8 / max(float(parts[2]), 0.01) / 1e6:.1f} Мбит/с")
        bad = vps.make_icmp_link("10.231.0.1", uuid, vps.xdns_password(), enc, "CI")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(xdns_client_cfg(bad, 21811), f)
        procs.append(subprocess.Popen(["ip", "netns", "exec", "icmpc", XRAY, "run", "-c", path],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV))
        time.sleep(2)
        r = sh("ip netns exec icmpc curl -s -o /dev/null -w '%{http_code}' --max-time 15 "
               f"-x http://127.0.0.1:21811 {URL}")
        ok(r.stdout.strip() != "204", "ICMP-туннель с чужим паролем не работает", f"ответ {r.stdout.strip()}")
        sh("systemctl stop vedomyj-icmp")
        back = sh("ip netns exec icmpc ping -c2 -W2 10.231.0.1").returncode == 0
        ok(back, "ICMP-туннель остановлен — сервер снова отвечает на ping")
    finally:
        for p in procs:
            p.terminate()
        for r in rules:
            sh(f"iptables -D {r}")
        sh("systemctl disable --now vedomyj-icmp 2>/dev/null; ip netns del icmpc; ip link del vic0 2>/dev/null")


def sched_check() -> None:
    """1.38: «Расписание» и «Стук в дверь» по-настоящему: скрипт мастера ставит службы на эту машину; клиенты —
    «другие компьютеры» (сетевые пространства). Без стука порты закрыты; после стука открыты только стучавшему;
    повтор чужого пакета не открывает; работают ссылки сегодняшнего и завтрашнего дня; «Продлить» сохраняет порты."""
    from pult import schedule
    nets = {"schc": ("vsc0", "vsc1", "10.232.0"), "schd": ("vsd0", "vsd1", "10.233.0")}
    for ns, (a_, b_, net) in nets.items():
        sh(f"ip netns del {ns} 2>/dev/null; ip link del {a_} 2>/dev/null")
        sh(f"ip netns add {ns}; ip link add {a_} type veth peer name {b_}; ip link set {b_} netns {ns}; "
           f"ip addr add {net}.1/24 dev {a_}; ip link set {a_} up; ip netns exec {ns} ip addr add {net}.2/24 dev {b_}; "
           f"ip netns exec {ns} ip link set {b_} up; ip netns exec {ns} ip link set lo up")
    key, uid, pw = schedule.new_key(), subprocess.run([XRAY, "uuid"], capture_output=True, text=True).stdout.strip(), vps.xdns_password()
    procs = []

    def tcp_open(ns: str, host: str, port: int) -> bool:
        return sh(f"ip netns exec {ns} timeout 4 bash -c 'echo > /dev/tcp/{host}/{port}'").returncode == 0

    def run_ns(ns: str, cmd: str) -> subprocess.CompletedProcess:
        return sh(f"cd {ROOT} && ip netns exec {ns} python3 -c \"{cmd}\"")

    try:
        t0 = time.time()
        out = subprocess.run(["bash", "-s"], input=vps.sched_script(key, uid, pw, knock=True), capture_output=True,
                             text=True, timeout=900)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        ok(bool(res), f"Расписание: скрипт мастера поставил службы ({time.time() - t0:.0f} с)", err or out.stderr[-300:])
        if not res:
            print(sh("cat /tmp/vedomyj-sched-test.log; journalctl -u vedomyj-sched -u vedomyj-knock -n 30 --no-pager").stdout[-2000:])
            return
        r = vps.parse_sched_result(res)
        sched = {"key": key, "uid": uid, "pw": pw, "enc": r["enc"], "ports": r["ports"], "kp": r["kp"], "until": r["until"]}
        perm = sh(f"stat -c '%a %U' {vps.SCHED_DIR}/keys {vps.SCHED_DIR}/config.json").stdout.split("\n")
        ok(perm[0].strip() == "600 root" and perm[1].strip().startswith("640 root"), "Расписание: ключи и настройки закрыты от чужих", " / ".join(perm))
        today = schedule.day_of()
        tags = sh(f"grep -o 'sched-[0-9]*-tcp' {vps.SCHED_DIR}/config.json").stdout.split()
        ok(sorted(tags) == [f"sched-{d}-tcp" for d in (today - 1, today, today + 1)], "Расписание: сервер держит вчера, сегодня и завтра", " ".join(tags))
        ok(r["until"] >= today + schedule.DAYS - 1, "Расписание: дней в запасе — год", f"до дня {r['until']}, сегодня {today}")
        timer = sh("systemctl is-enabled vedomyj-sched-day.timer").stdout.strip()
        ok(timer == "enabled", "Расписание: каждую ночь сервер сам собирает новый день (таймер)", timer)
        tport = r["ports"][schedule.slot(today)][0]
        ok(not tcp_open("schc", "10.232.0.1", tport), "Стук в дверь: без стука порт расписания закрыт (сервер «пустой»)")
        ok(tcp_open("schc", "10.232.0.1", 22) or sh("ss -Hltn | grep -q ':22 '").returncode != 0,
           "Стук в дверь: SSH не закрывается")
        # стук из «другого компьютера»; заодно запоминаем пакет, чтобы потом повторить его из третьего
        pkt_file = os.path.join(tempfile.gettempdir(), "knock.bin")
        k = run_ns("schc", f"from pult import schedule as s; import socket; p=s.knock_packet('{key}'); open('{pkt_file}','wb').write(p); "
                           f"x=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); x.sendto(p, ('10.232.0.1', {r['kp']}))")
        time.sleep(0.6)
        ok(k.returncode == 0 and tcp_open("schc", "10.232.0.1", tport), "Стук в дверь: после стука порт открыт", k.stderr[-200:])
        run_ns("schd", f"import socket; x=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); x.sendto(open('{pkt_file}','rb').read(), ('10.233.0.1', {r['kp']}))")
        time.sleep(0.6)
        ok(not tcp_open("schd", "10.233.0.1", tport), "Стук в дверь: повтор чужого пакета с другого адреса порт не открывает")
        run_ns("schd", f"from pult import schedule as s; import socket; x=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
                       f"x.sendto(s.knock_packet('{schedule.new_key()}'), ('10.233.0.1', {r['kp']}))")
        time.sleep(0.6)
        ok(not tcp_open("schd", "10.233.0.1", tport), "Стук в дверь: стук с чужим ключом не открывает")
        # ссылки дня — как их собирает программа
        for day, label in ((today, "сегодня"), (today + 1, "завтра")):
            made = schedule.links_for(sched, "10.232.0.1", "CI", day)
            for n, (kind, link) in enumerate(made):
                port = 21820 + (day - today) * 10 + n
                path = os.path.join(tempfile.gettempdir(), f"server-check-sched-{port}.json")
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(xdns_client_cfg(link, port), f)
                procs.append(subprocess.Popen(["ip", "netns", "exec", "schc", XRAY, "run", "-c", path],
                                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV))
                time.sleep(1.5)
                rr = sh(f"ip netns exec schc curl -s -o /dev/null -w '%{{http_code}}' --max-time 30 -x http://127.0.0.1:{port} {URL}")
                ok(rr.stdout.strip() == "204", f"Расписание ({label}, {kind.upper()}): сайт открывается после стука",
                   f"ответ {rr.stdout.strip()}")
        d1, d2 = schedule.dialect_for(key, today), schedule.dialect_for(key, today + 1)
        ok(d1 != d2 and schedule.slot(today) != schedule.slot(today + 1), "Расписание: завтра другой вид и другие порты")
        # «Продлить»: те же ключи и порты
        out = subprocess.run(["bash", "-s"], input=vps.sched_script(key, uid, pw, knock=True, renew=True),
                             capture_output=True, text=True, timeout=900)
        res2 = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        r2 = vps.parse_sched_result(res2) if res2 else {}
        ok(bool(r2) and r2["ports"] == r["ports"] and r2["enc"] == r["enc"], "Расписание: «Продлить» оставляет ключи и порты",
           next((ln for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), ""))
    finally:
        for p in procs:
            p.terminate()
        sh("systemctl disable --now vedomyj-sched vedomyj-knock vedomyj-sched-day.timer 2>/dev/null")
        left = sh("iptables -S INPUT | grep -c vknock").stdout.strip()
        ok(left in ("", "0"), "Расписание остановлено — правила стука убраны", f"правил осталось: {left}")
        for ns, (a_, _b, _n) in nets.items():
            sh(f"ip netns del {ns}; ip link del {a_} 2>/dev/null")


class UdpTap:
    """Пересылка UDP с записью первых пакетов в обе стороны (что видит провайдер у варианта UDP)."""

    LIMIT = 400

    def __init__(self, target: int):
        import socket
        import threading
        self.target, self.up, self.down = target, [], []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.peers: dict = {}
        self._socket, self._threading = socket, threading
        threading.Thread(target=self._loop, daemon=True).start()

    def _back(self, addr, up) -> None:
        while True:
            try:
                data = up.recv(65536)
            except OSError:
                return
            if len(self.down) < self.LIMIT:
                self.down.append(data)
            try:
                self.sock.sendto(data, addr)
            except OSError:
                return

    def _loop(self) -> None:
        while True:
            try:
                data, addr = self.sock.recvfrom(65536)
            except OSError:
                return
            up = self.peers.get(addr)
            if up is None:
                up = self._socket.socket(self._socket.AF_INET, self._socket.SOCK_DGRAM)
                up.connect(("127.0.0.1", self.target))
                self.peers[addr] = up
                self._threading.Thread(target=self._back, args=(addr, up), daemon=True).start()
            if len(self.up) < self.LIMIT:
                self.up.append(data)
            try:
                up.send(data)
            except OSError:
                pass

    def close(self) -> None:
        self.sock.close()
        for up in self.peers.values():
            up.close()


NS, HOST_IP, NS_IP = "protoc", "10.230.0.1", "10.230.0.2"   # «другой компьютер» для своего протокола
FREEZE_PKTS = 25   # так ТСПУ в ноябре 2026 морозят сети хостингов: соединение TCP замирает после ~25 пакетов


def ns_client(link: str, port: int, name: str) -> subprocess.Popen:
    """Клиент Xray в отдельном сетевом пространстве (как другой компьютер, сеть 1500 байт)."""
    srv = links.parse_link(link)
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "http", "settings": {}}],
           "outbounds": [dict(srv.outbound, tag="proxy")]}
    path = os.path.join(tempfile.gettempdir(), f"server-check-ns-{port}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    test = subprocess.run([XRAY, "run", "-test", "-c", path], capture_output=True, text=True, env=ENV)
    ok(test.returncode == 0, f"Xray принимает настройки: {name}", (test.stdout + test.stderr).strip()[-300:] if test.returncode else "")
    proc = subprocess.Popen(["ip", "netns", "exec", NS, XRAY, "run", "-c", path], stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, env=ENV)
    time.sleep(2)
    return proc


def ns_fetch(port: int, url: str, timeout: int = 60) -> tuple[int, int, float]:
    """Скачать из «другого компьютера» через его клиента: (код, байт, секунд)."""
    r = sh(f"ip netns exec {NS} curl -s -o /dev/null -w '%{{http_code}} %{{size_download}} %{{time_total}}' "
           f"--max-time {timeout} -A 'Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0' -x http://127.0.0.1:{port} '{url}'")
    try:
        code, size, sec = r.stdout.split()[:3]
        return int(code), int(float(size)), float(sec)
    except ValueError:
        return 0, 0, 0.0


def ns_big(port: int, timeout: int = 45) -> tuple[int, int, float]:
    best = (0, 0, 0.0)
    for url in BIG_URLS:
        got = ns_fetch(port, url, timeout)
        if got[0] == 200 and got[1] >= 900000:
            return got
        best = max(best, got, key=lambda g: g[1])
    return best


def mbit(n: int, sec: float) -> str:
    return f"{n} байт за {sec:.1f} с ≈ {n * 8 / max(sec, 0.01) / 1e6:.1f} Мбит/с"


def proto_check() -> None:
    """1.28 (VEDOMYJ 2): скрипт программы ставит службу с тремя вариантами (TCP, HTTP, UDP + прыжки по портам),
    клиенты по ссылкам программы подключаются через «прослушку» и из «другого компьютера». Потом — блокировка как
    у ТСПУ в ноябре 2026: любое соединение TCP к серверу замирает после 25 пакетов. Честный замер: какой вариант
    проходит. Чужой пароль не подходит, новый диалект отключает старые ссылки."""
    import proto_lab  # рядом, в build/
    from pult import dialect

    def install(dial, uid, pw):
        out = subprocess.run(["bash", "-s"], input=vps.proto_script(dial, uid, pw, iface="vpc0"), capture_output=True,
                             text=True, timeout=600)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        return res, err, out

    sh(f"ip netns add {NS}; ip link add vpc0 type veth peer name vpc1; ip link set vpc1 netns {NS}; "
       f"ip addr add {HOST_IP}/24 dev vpc0; ip link set vpc0 up; "
       f"ip netns exec {NS} ip addr add {NS_IP}/24 dev vpc1; ip netns exec {NS} ip link set vpc1 up; "
       f"ip netns exec {NS} ip link set lo up")
    uid = subprocess.run([XRAY, "uuid"], capture_output=True, text=True).stdout.strip()
    dial, pw = dialect.make(), vps.xdns_password()
    res, err, out = install(dial, uid, pw)
    ok(bool(res), "Свой протокол установлен скриптом программы", vps.ERRORS.get(err, err) or out.stderr[-300:])
    if not res:
        print(sh("cat /tmp/pult-proto-test.log; journalctl -u vedomyj-proto -n 30 --no-pager").stdout[-1500:])
        return
    r = vps.parse_proto_result(res)
    ok(r["tcp"] in dialect.PORTS and r["http"] in dialect.PORTS and r["udp"] in dialect.UPORTS and r["hop"]
       and r["https"] in dialect.HPORTS and r["quic"] in dialect.UPORTS and r["quic"] != r["udp"] and len(r["pin"]) == 64,
       "Пять входов: два порта HTTP, порт HTTPS, два порта UDP для видеозвонков, блок прыжков, отпечаток сертификата",
       f"TCP {r['tcp']}, HTTP {r['http']}, UDP {r['udp']}, прыжки {r['hop']}–{r['hop'] + 999}, HTTPS {r['https']}, QUIC {r['quic']}")
    import hashlib
    import ssl
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        import socket as _socket
        with _socket.create_connection(("127.0.0.1", r["https"]), timeout=10) as raw, \
                ctx.wrap_socket(raw, server_hostname=dial["host"]) as tls:
            der = tls.getpeercert(binary_form=True)
        got = hashlib.sha256(der).hexdigest()
    except OSError as exc:
        got = f"ошибка: {exc}"
    subj = sh("openssl x509 -in /usr/local/etc/xray-proto/cert.pem -noout -subject").stdout.strip()
    ok(got == r["pin"] and dial["host"] in subj, "HTTPS: сертификат на имя «сайта» диалекта, отпечаток совпадает с ответом",
       subj)
    ok(r["enc"].startswith("mlkem768x25519plus.random.") and f".{dial['encPad']}." in r["enc"],
       "Шифрование: вид «полностью случайный» и свой паддинг длин", r["enc"][:60] + "…")
    conf = sh("cat /usr/local/etc/xray-proto/config.json").stdout
    perm = sh("stat -c '%a %U' /usr/local/etc/xray-proto/config.json").stdout.strip()
    ok(not any(m in conf for m in ("__PORT__", "__PORT2__", "__UPORT__", "__DEC__")) and r["enc"].split(".")[-1] not in conf and conf.count('"decryption":"mlkem768x25519plus.random.') == 3
       and perm == "640 root", "Ключ шифрования — на сервере, у всех трёх входов; настройки закрыты от чужих глаз", perm)
    hop_rule = f"-i vpc0 -p udp --dport {r['hop']}:{r['hop'] + 999} -j REDIRECT --to-ports {r['udp']}"
    ok(sh(f"iptables -t nat -C PREROUTING {hop_rule}").returncode == 0, "Прыжки: блок портов перенаправлен на порт UDP")
    procs, taps = [], []
    text = lambda b: sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13)) * 100 // max(len(b), 1)  # noqa: E731

    def client(link, cport, name, udp=False):
        srv = links.parse_link(link)
        v = srv.outbound["settings"]["vnext"][0]
        tap = UdpTap(v["port"]) if udp else proto_lab.Tap(v["port"])
        taps.append(tap)
        v["port"] = tap.port
        cfg = {"log": {"loglevel": "warning"},
               "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport, "protocol": "http", "settings": {}}],
               "outbounds": [dict(srv.outbound, tag="proxy")]}
        procs.append(run_xray(cfg, name))
        return tap

    def big(cport, what):
        for url in BIG_URLS:
            code2, n2, sec2 = fetch(cport, url, timeout=120, limit=1000000)
            if code2 == 200:
                break
        ok(code2 == 200 and n2 > 0, f"{what}: скачивание 1 МБ", mbit(n2, sec2))

    try:
        # 1. через «прослушку» на этой машине: работает ли и как выглядит для провайдера
        name = "Свой протокол"
        tap = client(vps.make_proto_link("127.0.0.1", r["tcp"], uid, r["enc"], dial, pw, "CI"), 21900, f"{name} TCP")
        code, n, sec = fetch(21900, URL)
        ok(code == 204, f"{name} TCP: сайт открывается", f"ответ {code}, {sec:.1f} с")
        if code == 204:
            big(21900, f"{name} TCP")
        up, down = bytes(tap.up), bytes(tap.down)
        ok(up.startswith(dialect.request(dial).encode()) and down.startswith(dialect.response(dial).encode())
           and text(up) >= 95 and text(down) >= 95, "TCP: провайдер видит HTTP-запрос и ответ, дальше — текст",
           f"клиент→сервер: {proto_lab.stats(up)}; сервер→клиент: {proto_lab.stats(down)}")
        tap = client(vps.make_proto_http_link("127.0.0.1", r["http"], uid, r["enc"], dial, "CI"), 21903, f"{name} HTTP")
        code, n, sec = fetch(21903, URL)
        ok(code == 204, f"{name} HTTP: сайт открывается", f"ответ {code}, {sec:.1f} с")
        if code == 204:
            big(21903, f"{name} HTTP")
        up, down = bytes(tap.up), bytes(tap.down)
        ok(dial["path"].encode() in up and f"Host: {dial['host']}".encode() in up and b"HTTP/1.1 200" in down,
           "HTTP: провайдер видит обычные запросы HTTP к своему пути и сайту",
           f"клиент→сервер: {proto_lab.stats(up)}; сервер→клиент: {proto_lab.stats(down)}")
        utap = client(vps.make_proto_udp_link("127.0.0.1", r["udp"], uid, r["enc"], dial, pw, "CI"), 21904, f"{name} UDP", udp=True)
        code, n, sec = fetch(21904, URL)
        ok(code == 204, f"{name} UDP: сайт открывается", f"ответ {code}, {sec:.1f} с")
        if code == 204:
            big(21904, f"{name} UDP")
        hc = bytes.fromhex(f"80{dial['rtpPt']:02x}")
        rtp_up = sum(1 for p in utap.up if p[:2] == hc and p[8:12].hex() == dial["ssrcC"])
        rtp_dn = sum(1 for p in utap.down if p[:2] == hc and p[8:12].hex() == dial["ssrcS"])
        ok(utap.up and utap.down and rtp_up == len(utap.up) and rtp_dn == len(utap.down),
           "UDP: каждый пакет — с заголовком RTP (как видеозвонок), дальше — шум",
           f"пакетов туда {len(utap.up)} (RTP {rtp_up}), обратно {len(utap.down)} (RTP {rtp_dn}); "
           f"{proto_lab.stats(b''.join(p[12:] for p in utap.up[:50]))}")
        client(vps.make_proto_link("127.0.0.1", r["tcp"], uid, r["enc"], dial, vps.xdns_password(), "CI"), 21901, f"{name} с чужим паролем")
        code = fetch(21901, URL, timeout=15)[0]
        ok(code != 204, f"{name} TCP с чужим паролем не работает", f"ответ {code}")
        client(vps.make_proto_udp_link("127.0.0.1", r["udp"], uid, r["enc"], dial, vps.xdns_password(), "CI"), 21905,
               f"{name} UDP с чужим паролем", udp=True)
        code = fetch(21905, URL, timeout=15)[0]
        ok(code != 204, f"{name} UDP с чужим паролем не работает", f"ответ {code}")

        # 2. «другой компьютер» (своя сеть 1500 байт): все три варианта, UDP — с прыжками по портам
        lt = vps.make_proto_link(HOST_IP, r["tcp"], uid, r["enc"], dial, pw, "CI")
        lh = vps.make_proto_http_link(HOST_IP, r["http"], uid, r["enc"], dial, "CI")
        lu = vps.make_proto_udp_link(HOST_IP, r["udp"], uid, r["enc"], dial, pw, "CI", r["hop"])
        ls = vps.make_proto_https_link(HOST_IP, r["https"], uid, dial, r["pin"], "CI")
        lq = vps.make_proto_quic_link(HOST_IP, r["quic"], dial, pw, r["pin"], "CI")
        for link, cport, what in ((lt, 21910, "TCP"), (lh, 21911, "HTTP"), (lu, 21912, "UDP с прыжками"),
                                  (ls, 21914, "HTTPS"), (lq, 21915, "QUIC")):
            procs.append(ns_client(link, cport, f"{name} {what} с другого компьютера"))
        plain = {}
        for cport, what in ((21910, "TCP"), (21911, "HTTP"), (21912, "UDP"), (21914, "HTTPS"), (21915, "QUIC")):
            code, n, sec = ns_fetch(cport, URL)
            ok(code == 204, f"{name} {what} с другого компьютера: сайт открывается", f"ответ {code}, {sec:.1f} с")
            plain[what] = ns_big(cport, 90)
            print(f"[INFO] {name} {what} с другого компьютера, 1 МБ без блокировки — "
                  f"ответ {plain[what][0]}, {mbit(plain[what][1], plain[what][2])}", flush=True)
        for _ in range(3):
            ns_fetch(21912, URL, 30)
        nat = sh("iptables -t nat -L PREROUTING -v -n -x").stdout
        hits = next((int(ln.split()[0]) for ln in nat.splitlines()
                     if f"dpts:{r['hop']}:{r['hop'] + 999}" in ln and "redir ports" in ln), 0)
        ok(hits > 0, "UDP: пакеты идут на порты из блока прыжков (сервер перенаправляет их)", f"пакетов через прыжки: {hits}")
        # счётчик правила nat считает только первые пакеты новых потоков: столько соединений ушло на порты прыжков
        sh("command -v conntrack >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack >/dev/null 2>&1")
        ct = sh(f"conntrack -L -p udp -s {NS_IP} 2>/dev/null").stdout
        ports = {ln.split("dport=")[1].split()[0] for ln in ct.splitlines() if f"dst={HOST_IP}" in ln and "dport=" in ln}
        used = sorted(int(p) for p in ports if p.isdigit() and r["hop"] <= int(p) <= r["hop"] + 999)
        print(f"[INFO] UDP: разных портов из блока прыжков сейчас в таблице соединений — {len(used)}"
              + (f" (например {', '.join(map(str, used[:6]))})" if used else "") if ct else
              "[INFO] UDP: таблица соединений ядра недоступна — сколько портов использовано, не видно", flush=True)

        # 3. блокировка как у ТСПУ: любое соединение TCP к серверу замирает после 25 пакетов (в обе стороны)
        sh(f"ip netns exec {NS} sysctl -qw net.netfilter.nf_conntrack_acct=1")
        cb = f"-m connbytes --connbytes {FREEZE_PKTS + 1}: --connbytes-dir both --connbytes-mode packets -j DROP"
        for rule in (f"OUTPUT -p tcp -d {HOST_IP} {cb}", f"INPUT -p tcp -s {HOST_IP} {cb}"):
            add = sh(f"ip netns exec {NS} iptables -I {rule}")
            ok(add.returncode == 0, "Блокировка ТСПУ включена (правило iptables)", add.stderr[-200:])
        print(f"--- Блокировка ТСПУ: соединение TCP к серверу замирает после {FREEZE_PKTS} пакетов ---", flush=True)
        frozen = {}
        for cport, what in ((21910, "TCP"), (21911, "HTTP"), (21912, "UDP"), (21914, "HTTPS"), (21915, "QUIC")):
            small = ns_fetch(cport, URL, 30)
            frozen[what] = ns_big(cport, 45)
            print(f"[INFO] Под блокировкой, {what}: маленькая страница — ответ {small[0]} за {small[2]:.1f} с; "
                  f"1 МБ — ответ {frozen[what][0]}, {mbit(frozen[what][1], frozen[what][2])}", flush=True)
        ok(not (frozen["TCP"][0] == 200 and frozen["TCP"][1] >= 900000),
           "Блокировка работает: обычный TCP замерзает на большом скачивании", f"{frozen['TCP'][1]} байт")
        ok(frozen["UDP"][0] == 200 and frozen["UDP"][1] >= 900000, "Под блокировкой ТСПУ вариант UDP качает 1 МБ",
           mbit(frozen["UDP"][1], frozen["UDP"][2]))
        ok(frozen["QUIC"][0] == 200 and frozen["QUIC"][1] >= 900000, "Под блокировкой ТСПУ вариант QUIC качает 1 МБ",
           mbit(frozen["QUIC"][1], frozen["QUIC"][2]))
        hp = frozen["HTTP"][0] == 200 and frozen["HTTP"][1] >= 900000
        print(("[OK]   " if hp else "[INFO] ") + "Под блокировкой ТСПУ вариант HTTP " +
              ("тоже качает 1 МБ" if hp else "большое скачивание не проходит (приём идёт одним соединением)"), flush=True)
        sh(f"ip netns exec {NS} iptables -F")

        # 4. «Новый диалект»: переустановка — старые ссылки больше не подходят, новые работают
        dial2, pw2 = dialect.make(), vps.xdns_password()
        res2, err2, out2 = install(dial2, uid, pw2)
        ok(bool(res2), "Новый диалект установлен", vps.ERRORS.get(err2, err2))
        if res2:
            r2 = vps.parse_proto_result(res2)
            client(vps.make_proto_link("127.0.0.1", r2["tcp"], uid, r2["enc"], dial2, pw2, "CI"), 21902, f"{name}, новый диалект")
            procs.append(ns_client(vps.make_proto_udp_link(HOST_IP, r2["udp"], uid, r2["enc"], dial2, pw2, "CI", r2["hop"]),
                                   21913, f"{name} UDP, новый диалект"))
            code_new = fetch(21902, URL)[0]
            code_new_u = ns_fetch(21913, URL)[0]
            code_old = fetch(21900, URL, timeout=15)[0]
            code_old_u = ns_fetch(21912, URL, 20)[0]
            ok(code_new == 204 and code_new_u == 204 and code_old != 204 and code_old_u != 204,
               "Новый диалект работает (TCP и UDP), старые ссылки — нет",
               f"новые {code_new}/{code_new_u}, старые {code_old}/{code_old_u}")
            if r2["hop"]:
                hop_rule = f"-i vpc0 -p udp --dport {r2['hop']}:{r2['hop'] + 999} -j REDIRECT --to-ports {r2['udp']}"
    finally:
        for p in procs:
            p.terminate()
        for t in taps:
            t.close()
    stop = sh(f"systemctl stop vedomyj-proto; iptables -t nat -C PREROUTING {hop_rule}")
    ok(stop.returncode != 0, "Остановка своего протокола убирает перенаправление портов прыжков")
    sh(f"ip netns del {NS}; ip link del vpc0")


def panel_check(main_links: list[str]) -> None:
    """1.35.1: панель своего сервера на настоящем сервере: обновление Xray не меняет ключи и настройки,
    после него подключение по старой ссылке работает; перезапуск; версия в состоянии; ключ входа без пароля."""
    import hashlib

    def run(body: str, timeout: int = 600) -> tuple[str, str, str]:
        out = subprocess.run(["bash", "-s"], input=body, capture_output=True, text=True, timeout=timeout)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        return res, err, out.stdout + out.stderr

    def digest(path: str) -> str:
        try:
            return hashlib.sha256(open(path, "rb").read()).hexdigest()
        except OSError:
            return ""
    cfgs = ["/usr/local/etc/xray/config.json", "/usr/local/etc/xray-xdns/config.json", "/usr/local/etc/xray-proto/config.json"]
    before = {c: digest(c) for c in cfgs}
    res, err, text = run(vps.panel_script("update"))
    try:
        old, new, _ip6 = vps.parse_update(res)
        ok(True, "Обновление Xray на сервере (панель)", f"{old} → {new}")
    except vps.VpsError:
        ok(False, "Обновление Xray на сервере (панель)", err or text[-300:])
    ok(all(digest(c) == h for c, h in before.items()), "После обновления ключи и настройки сервера те же")
    ok(sh("systemctl is-active xray").stdout.strip() == "active", "Xray работает после обновления")
    ok(not os.path.exists("/usr/local/bin/xray.enigma-old"), "Копия прежней версии убрана")
    p = client(main_links[0], 20850, "клиент после обновления")
    try:
        code = via_proxy(20850)
        ok(code == 204, "Подключение по прежней ссылке после обновления", f"ответ {code}")
    finally:
        p.terminate()
    res, err, text = run(vps.panel_script("restart"), 120)
    ok(res == "ok", "Перезапуск Xray (панель)", err or text[-200:])
    res, err, _ = run(vps.status_script(), 60)
    st = vps.parse_status(res) if res else {}
    ok(bool(st.get("version")) and st.get("xray") == "active", "Состояние сервера с версией Xray", str(st.get("version")))
    # вход без пароля: ключ дописывается root-у и убирается (настоящий ssh-keygen)
    tmp = "/tmp/enigma-key-check"
    sh(f"rm -f {tmp} {tmp}.pub; ssh-keygen -q -t ed25519 -N '' -C enigma -f {tmp}")
    try:
        pub = vps.check_pubkey(open(tmp + ".pub").read())
    except (OSError, vps.VpsError) as exc:
        ok(False, "ssh-keygen создаёт ключ в нужном виде", str(exc))
        return
    ak = os.path.join(sh('printf %s "$HOME"').stdout or "/root", ".ssh", "authorized_keys")
    _r, _e, text = run(vps.with_key(vps.status_script(), pub), 60)
    ok("PULT_KEY:ok" in text and pub in open(ak).read(), "Ключ входа без пароля дописан на сервер")
    res, _e, _t = run(vps.key_remove_script(pub), 60)
    ok(res == "ok" and pub not in open(ak).read(), "Ключ входа без пароля убирается с сервера")
    sh(f"rm -f {tmp} {tmp}.pub")


def friend_check(host: str) -> None:
    """1.38.5: ключ для друга на настоящем сервере — создаётся, по нему подключается, отзывается и перестаёт работать.
    (Раньше не проверялся вживую, и временный конфиг «config.json.new» Xray 26 не принимал: формат — по расширению.)"""
    def run(body: str) -> tuple[str, str]:
        out = subprocess.run(["bash", "-s"], input=body, capture_output=True, text=True, timeout=180)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        return res, err or (out.stdout + out.stderr)[-300:]
    res, err = run(vps.friend_script("add"))
    try:
        fl = vps.make_links(host, res, "Check · Friend")
    except vps.VpsError:
        ok(False, "Ключ для друга создаётся на сервере", err[-200:])
        return
    ok(True, "Ключ для друга создаётся на сервере")
    fid = res.split("|", 1)[0]
    p = client(fl[0], 20870, "клиент друга")
    try:
        code = via_proxy(20870)
        ok(code == 204, "Друг подключается по своему ключу", f"ответ {code}")
    finally:
        p.terminate()
    res, err = run(vps.friend_script("remove", fid))
    ok(bool(res), "Ключ друга отзывается", "" if res else err[-200:])
    p = client(fl[0], 20871, "клиент друга после отзыва")
    try:
        code = via_proxy(20871, tries=1, timeout=8)
        ok(code != 204, "Отозванный ключ больше не работает", f"ответ {code}")
    finally:
        p.terminate()


def sub_check(main_links: list[str]) -> None:
    """1.39.3: подписка своего сервера — Caddy ставится (с проверкой суммы), отдаёт список по метке, на чужую метку — 404,
    после обновления списка ссылка отдаёт новое. Сертификат здесь «internal» (у CI нет публичного адреса для Let's Encrypt)."""
    import base64 as b64
    import ssl
    import urllib.error
    import urllib.request
    def run(body: str) -> tuple[str, str]:
        out = subprocess.run(["bash", "-s"], input=body, capture_output=True, text=True, timeout=400)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        logs = " / ".join(ln[5:] for ln in out.stdout.splitlines() if ln.startswith("LOG: "))
        return res, (err + " " + logs).strip() or (out.stdout + out.stderr)[-300:]
    def get(tok: str) -> tuple[int, str]:
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(vps.sub_url("127.0.0.1", vps.SUB_PORT, tok), context=ctx, timeout=10) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, ""
        except Exception as exc:  # noqa: BLE001
            return 0, str(exc)[:120]
    me, fr = vps.sub_token(), vps.sub_token()
    res, err = run(vps.sub_script("127.0.0.1", {me: main_links, fr: main_links[:1]}, install=True, tls="internal"))
    try:
        got_cert = vps.parse_sub_full(res)[1]
    except vps.VpsError:
        got_cert = False
    ok(got_cert, "Подписка ставится на сервер и отвечает по HTTPS", res or err[-600:])
    if not vps.parse_sub_pin(res)[1]:
        print("    ключ Enigma:", vps.sub_pin_why(res), err[-300:], flush=True)
    code, body = get(me)
    got = b64.b64decode(body).decode() if code == 200 else ""
    ok(code == 200 and got.splitlines() == main_links, "Ссылка подписки отдаёт все свои подключения", f"ответ {code}")
    code, _ = get(vps.sub_token())
    ok(code == 404, "Чужая метка — 404", f"ответ {code}")
    from pult import subscription
    pport, pin = vps.parse_sub_pin(res)
    try:
        s = subscription.fetch(subscription.normalize_url(vps.enigma_key("127.0.0.1", pport, me, pin)), timeout=15)
        ok(bool(pin) and len(s.servers) == len(main_links), "Короткий ключ Enigma: подписка без сертификата, проверка по отпечатку")
    except Exception as exc:  # noqa: BLE001
        ok(False, "Короткий ключ Enigma: подписка без сертификата, проверка по отпечатку", str(exc)[:200])
    try:
        subscription.fetch(subscription.normalize_url(vps.enigma_key("127.0.0.1", pport or 2097, me, "A" * 22)), timeout=10)
        ok(False, "Чужой отпечаток не принимается")
    except Exception:  # noqa: BLE001
        ok(True, "Чужой отпечаток не принимается")
    res, err = run(vps.sub_script("127.0.0.1", {me: main_links[:1]}, tls="internal"))
    code_me, body = get(me)
    code_fr, _ = get(fr)
    ok(code_me == 200 and b64.b64decode(body).decode() == main_links[0] and code_fr == 404,
       "Обновление списка доходит само, удалённая метка перестаёт отвечать", f"{code_me}/{code_fr} {err[-120:] if not res else ''}")


def warp_exit_check(main_links: list[str]) -> None:
    """1.38.5: «Выход через WARP» на настоящем сервере: сервер сам получает WARP, сайты через VPN видят Cloudflare
    (trace: warp=on), «напрямую» возвращает прежний выход, остальной конфиг не меняется."""
    cfg_path = "/usr/local/etc/xray/config.json"

    def run(on: bool) -> tuple[str, str, str]:
        out = subprocess.run(["bash", "-s"], input=vps.warp_exit_script(on), capture_output=True, text=True, timeout=300)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        return res, err, out.stdout + out.stderr

    def trace(port: int) -> str:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{port}"}))
        for _ in range(10):  # первые секунды после перезапуска Xray с выходом WARP соединения ещё не идут
            try:
                with opener.open("https://www.cloudflare.com/cdn-cgi/trace", timeout=15) as r:
                    m = re.search(r"^warp=(\S+)", r.read(4096).decode("utf-8", "replace"), re.M)
                    return m.group(1) if m else "?"
            except OSError:
                time.sleep(3)
        return ""

    def semantic() -> dict:
        c = json.load(open(cfg_path))
        c["outbounds"] = [o for o in c.get("outbounds", []) if o.get("tag") != vps.WARP_TAG]
        c.setdefault("routing", {})["rules"] = [x for x in c["routing"].get("rules", []) if x.get("outboundTag") != vps.WARP_TAG]
        return c
    before = semantic()
    res, err, text = run(True)
    if err == "warpreg":
        print("  (Cloudflare не выдал WARP машине GitHub — проверка выхода через WARP пропущена; это не ошибка программы)")
        return
    if err == "warptest":
        # скрипт сам проверил, что данные через WARP не идут, и выход не включил — так и задумано; из облака
        # GitHub (Azure) Cloudflare отвечает через раз, поэтому это сведение, а не ошибка программы
        ok(json.load(open(cfg_path)) and semantic() == before, "WARP не ответил — конфиг сервера не тронут")
        print("  (из облака GitHub WARP сейчас не отвечает — проверка выхода через WARP пропущена)")
        return
    try:
        on, _ip = vps.parse_warp_exit(res)
    except vps.VpsError:
        on = False
    ok(on, "Выход через WARP включается на сервере",
       "" if on else (err + " | " if err else "") + "\n".join(ln for ln in text.splitlines()
                                                             if not ln.startswith("PULT_BACKUP:"))[-500:].replace("\n", " / "))
    if not on:
        return
    ok(sh("systemctl is-active xray").stdout.strip() == "active", "Xray работает с выходом через WARP")
    ok(oct(os.stat("/usr/local/etc/xray/warp-exit.json").st_mode & 0o777) == "0o600", "Ключ WARP на сервере закрыт (600)")
    p = client(main_links[0], 20860, "клиент с выходом через WARP")
    try:
        w = trace(20860)
        if w == "":
            # страница Cloudflare не ответила вовсе — сеть облака GitHub, а не программа; «warp=off» осталось бы ошибкой
            print("  [INFO] Cloudflare не ответил через выход WARP из облака GitHub — проверка «сайты видят WARP» пропущена")
        else:
            ok(w in ("on", "plus"), "Через VPN сайты видят WARP, а не адрес сервера", f"warp={w}")
    finally:
        p.terminate()
    res, err, text = run(True)
    ok(res.startswith("on|") and sum(o.get("tag") == vps.WARP_TAG for o in json.load(open(cfg_path))["outbounds"]) == 1,
       "Повторное включение ничего не ломает и не дублирует выход", err)
    res, err, text = run(False)
    ok(res.startswith("off|"), "Выход напрямую включается", "" if res.startswith("off|") else err or "без ответа")
    ok(semantic() == before and not any(o.get("tag") == vps.WARP_TAG for o in json.load(open(cfg_path))["outbounds"]),
       "После «напрямую» конфиг сервера прежний")
    p = client(main_links[0], 20861, "клиент с выходом напрямую")
    try:
        w = trace(20861)
        ok(w == "off", "Напрямую: сайты снова видят адрес сервера", f"warp={w}")
    finally:
        p.terminate()


def main() -> int:
    if os.geteuid() != 0:
        print("Нужен root: sudo python3 build/server_check.py")
        return 2
    rel = next((ln.split("=", 1)[1].strip().strip('"') for ln in open("/etc/os-release") if ln.startswith("PRETTY_NAME=")), "?")
    print(f"Система: {rel}, ядро {os.uname().release}")
    # На части образов GitHub порт 443 уже занят службой образа — на настоящем VPS мастер честно говорит «порт
    # занят», а здесь это не то, что проверяем: показываем, кто занял, и освобождаем (только на GitHub).
    def free_443() -> None:
        busy = sh(f"ss -ltnpH 'sport = :{vps.PORT_TCP}'").stdout.strip()
        if busy:
            print(f"[INFO] Порт {vps.PORT_TCP} на машине GitHub занят: {busy[:200]} — освобождаю")
            for pid in sorted(set(re.findall(r"pid=(\d+)", busy))):
                unit = sh(f"ps -o unit= -p {pid}").stdout.strip()
                sh(f"systemctl stop '{unit}'" if unit.endswith(".service") else f"kill {pid}")
            time.sleep(1)
    on_github = os.environ.get("GITHUB_ACTIONS") == "true"
    if on_github:
        free_443()
        # 1.38.3: на машинах GitHub IPv6 выключен настройкой (/proc/net/if_inet6 есть, но пуст) — включаем, чтобы
        # проверить вход по IPv6 (на настоящем VPS мастер берёт IPv6, только если он у сервера есть)
        if not _has_ipv6():
            sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 "
               "net.ipv6.conf.lo.disable_ipv6=0")
            time.sleep(1)
            print("[INFO] IPv6 на машине GitHub был выключен — включён для проверки: "
                  + ("есть" if _has_ipv6() else "не включился"))
    # 1. скрипт мастера — как на настоящем сервере
    for attempt in range(2):
        out = subprocess.run(["bash", "-s"], input=vps.script(), capture_output=True, text=True, timeout=900)
        res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
        # 1.38.5: на образе ubuntu-24.04 порт 443 иногда занимает служба, проснувшаяся во время установки пакетов
        if err != "port" or not on_github or attempt:
            break
        print("[INFO] Мастер сказал «порт 443 занят» — кто занял: " + sh("ss -ltnpH 'sport = :443'").stdout.strip()[:200])
        free_443()
    ok(bool(res), "Скрипт мастера поставил Xray и прислал ключи", err or out.stderr[-300:])
    if not res:
        for ln in out.stdout.splitlines():
            if ln.startswith("PULT_LOG:"):
                print("       | " + ln[9:][:200])
    if not res:
        return 1
    # 1.38.3: копия ключей для «Переезда» — в том же выводе; установка «с прежними ключами» даёт те же ключи
    backup = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_BACKUP:")), "")
    try:
        preset = vps.preset_from_backup(vps.parse_backup(backup))
        ok(preset["uuid"] == res.split("|")[0], "Мастер прислал копию ключей для переезда")
        again = subprocess.run(["bash", "-s"], input=vps.script(preset), capture_output=True, text=True, timeout=900)
        res2 = next((ln[12:] for ln in again.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
        ok(res2.split("|")[:4] == res.split("|")[:4], "Переезд: установка с прежними ключами — ключи и ссылки те же",
           "" if res2 else again.stdout[-300:])
    except vps.VpsError as exc:
        ok(False, "Мастер прислал копию ключей для переезда", str(exc))
    main_links = vps.make_links("127.0.0.1", res, "CI")[:2]
    procs = []
    try:
        for i, link in enumerate(main_links):
            procs.append(client(link, 20800 + i, f"клиент {i + 1}"))
            code = via_proxy(20800 + i)
            ok(code == 204, f"Подключение к своему серверу ({'TCP' if i == 0 else 'XHTTP'})", f"ответ {code}")
        # 1.38.3: основной вход слушает и IPv6 — запасной адрес, когда адрес IPv4 заблокирован
        if _has_ipv6():
            listen = sh(f"ss -ltnH 'sport = :{vps.PORT_TCP}'").stdout
            ok("[::]" in listen or "*:" in listen, "Основной вход слушает и IPv6", listen.strip()[:120])
            vps.ALLOW_LOCAL_V6 = True
            try:
                v6 = vps.v6_links(main_links, "127.0.0.1", "::1")
            finally:
                vps.ALLOW_LOCAL_V6 = False
            ok(len(v6) == 2, "Ссылки «· IPv6» строятся из тех же ключей", str(len(v6)))
            for i, link in enumerate(v6):
                procs.append(client(link, 20860 + i, f"клиент IPv6 {i + 1}"))
                code = via_proxy(20860 + i)
                ok(code == 204, f"Подключение к своему серверу по IPv6 ({'TCP' if i == 0 else 'XHTTP'})", f"ответ {code}")
        else:
            print("[INFO] IPv6 на этой машине выключен — проверка входа по IPv6 пропущена")
        # 2. мост: те же настройки, что пишет скрипт моста, — на соседних портах этой же машины
        uuid = subprocess.run([XRAY, "uuid"], capture_output=True, text=True).stdout.strip()
        keys = subprocess.run([XRAY, "x25519"], capture_output=True, text=True).stdout
        priv = next(ln.split(":", 1)[1].strip() for ln in keys.splitlines() if "private" in ln.lower())
        pub = next(ln.split(":", 1)[1].strip() for ln in keys.splitlines()
                   if ("public" in ln.lower() or "password" in ln.lower()) and "private" not in ln.lower())
        fwd = vps.parse_forward(main_links[0])
        cfg = vps.bridge_config(uuid, priv, "ab12cd34", "b1d9e", fwd, port_tcp=21443, port_xhttp=21444, listen="127.0.0.1")
        procs.append(run_xray(cfg, "мост"))
        blink = vps.make_links("127.0.0.1", f"{uuid}|{pub}|ab12cd34|b1d9e", "Мост", vps.RU_SNI)
        blink = [x.replace(":443?", ":21443?").replace(":8443?", ":21444?") for x in blink]
        for i, link in enumerate(blink):
            procs.append(client(link, 20900 + i, f"клиент моста {i + 1}"))
            code = via_proxy(20900 + i)
            ok(code == 204, f"Подключение через мост на свой сервер ({'TCP' if i == 0 else 'XHTTP'})", f"ответ {code}")
        code = via_proxy(20900, "https://ya.ru/")
        ok(code in (200, 301, 302, 403), "Российский сайт через мост открывается (напрямую с моста)", f"ответ {code}")
    finally:
        for p in procs:
            p.terminate()
    xdns_check()
    icmp_check()
    sched_check()
    proto_check()
    panel_check(main_links)
    friend_check("127.0.0.1")
    sub_check(main_links)
    warp_exit_check(main_links)
    awg_check()
    print(f"\nОшибок: {len(fails)}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
