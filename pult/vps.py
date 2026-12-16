"""Мастер своего сервера (VPS): ставит на сервер Xray с VLESS + Reality и запасным входом XHTTP.

Как это работает:
- программа открывает окно Windows с ssh (он встроен в Windows 10 и 11) и передаёт серверу скрипт установки;
- пароль от сервера человек вводит сам в этом окне — программа его не видит и нигде не хранит;
- скрипт ставит Xray официальным установщиком (github.com/XTLS/Xray-install), создаёт ключи и настройки,
  включает BBR и открывает порты, а в конце печатает строку PULT_RESULT с данными для подключения;
- ссылки собирает сама программа (по строгим шаблонам), сервер в ответе может прислать только значения.
"""

from __future__ import annotations

import os
import base64
import re
import shutil
import subprocess
import sys
import threading
import time
from urllib.parse import quote, unquote

IS_WINDOWS = sys.platform == "win32"
SNI = "www.microsoft.com"  # сайт, под который маскируется сервер (Reality)
PORT_TCP = 443
PORT_XHTTP = 8443

STEPS = {
    "packages": "Ставлю нужные пакеты на сервер",
    "xray": "Ставлю Xray на сервер",
    "keys": "Создаю ключи",
    "config": "Записываю настройки сервера",
    "tune": "Включаю ускорение BBR и открываю порты",
    "start": "Запускаю Xray на сервере",
    "update": "Скачиваю новую версию Xray",
    "check": "Проверяю настройки сервера с новой версией",
}
ERRORS = {
    "root": "нужен вход под пользователем root (в панели хостинга он обычно и выдаётся)",
    "os": "на сервере неподходящая система — нужна Ubuntu, Debian, CentOS, AlmaLinux или Rocky",
    "install": "не удалось установить Xray — у сервера нет доступа к GitHub или закончилось место",
    "keys": "Xray не создал ключи",
    "port": f"порт {PORT_TCP} на сервере занят другой программой (например, сайтом)",
    "config": "Xray не принял настройки",
    "service": "Xray на сервере не запустился",
    "noxray": "на сервере нет Xray, установленного программой — сначала настрой сервер мастером",
    "python": "на сервере нет python3, и его не удалось установить",
    "newconfig": "новая версия Xray не приняла настройки сервера — вернул прежнюю, всё работает как раньше",
    "key": "не удалось убрать ключ входа с сервера",
}

SCRIPT = r"""#!/bin/bash
# VEDOMYJ VPN: installs Xray (VLESS + Reality and XHTTP + Reality) with the official XTLS installer.
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
export DEBIAN_FRONTEND=noninteractive
say packages
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq curl unzip openssl >/dev/null 2>&1
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q curl unzip openssl >/dev/null 2>&1
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q curl unzip openssl >/dev/null 2>&1
else
  fail os
fi
command -v curl >/dev/null 2>&1 || fail os
if command -v ss >/dev/null 2>&1 && ss -ltnp 2>/dev/null | grep -E ':__PORT_TCP__\b' | grep -vq xray; then fail port; fi
say xray
# official installer; it asks the GitHub API for the latest version, which sometimes refuses (rate limit) -
# retry, then install a known good version without asking the API
XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh
for a in 1 2; do
  bash -c "$(curl -fsSL --retry 3 $XI)" @ install >/tmp/pult-xray-install.log 2>&1 && break
  sleep 5
done
[ -x /usr/local/bin/xray ] || bash -c "$(curl -fsSL --retry 3 $XI)" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1
XRAY=/usr/local/bin/xray
[ -x "$XRAY" ] || { tail -n 15 /tmp/pult-xray-install.log 2>/dev/null | sed 's/^/PULT_LOG:/'; fail install; }
say keys
UUID=$($XRAY uuid | tr -d ' \r\n')
KEYS=$($XRAY x25519)
PRIV=$(echo "$KEYS" | grep -i 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \r')
PUB=$(echo "$KEYS" | grep -iE 'public|password' | grep -vi 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \r')
SID=$(openssl rand -hex 8)
XPATH=$(openssl rand -hex 6)
[ -n "$UUID" ] && [ -n "$PRIV" ] && [ -n "$PUB" ] || fail keys
say config
# 1.38.3: the main entry listens on IPv4 and IPv6 at once (if the kernel has IPv6); the global IPv6 address
# goes to the client as a spare entry (a ban of the IPv4 address often leaves IPv6 working)
LISTEN=0.0.0.0
grep -q . /proc/net/if_inet6 2>/dev/null && LISTEN="::"  # /proc files always have size 0: read them
IP6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^(f[cd]|fe80)' | head -n1)
mkdir -p /usr/local/etc/xray
cat > /usr/local/etc/xray/config.json <<JSON
{
  "log": {"loglevel": "warning"},
  "inbounds": [
    {"tag": "reality", "listen": "$LISTEN", "port": __PORT_TCP__, "protocol": "vless",
     "settings": {"clients": [{"id": "$UUID", "flow": "xtls-rprx-vision"}], "decryption": "none"},
     "streamSettings": {"network": "tcp", "security": "reality",
       "realitySettings": {"dest": "__SNI__:443", "serverNames": ["__SNI__"], "privateKey": "$PRIV", "shortIds": ["$SID"]}},
     "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}},
    {"tag": "xhttp", "listen": "$LISTEN", "port": __PORT_XHTTP__, "protocol": "vless",
     "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
     "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/$XPATH"}, "security": "reality",
       "realitySettings": {"dest": "__SNI__:443", "serverNames": ["__SNI__"], "privateKey": "$PRIV", "shortIds": ["$SID"]}},
     "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}}
  ],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
  "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]}
}
JSON
if ! $XRAY run -test -c /usr/local/etc/xray/config.json >/dev/null 2>&1; then
  [ "$LISTEN" = "::" ] || fail config
  # IPv6 is there but not usable for listening - IPv4 only, as before
  sed -i 's/"listen": "::"/"listen": "0.0.0.0"/' /usr/local/etc/xray/config.json; IP6=""
  $XRAY run -test -c /usr/local/etc/xray/config.json >/dev/null 2>&1 || fail config
fi
say tune
if ! grep -q 'tcp_congestion_control=bbr' /etc/sysctl.conf 2>/dev/null; then
  printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' >> /etc/sysctl.conf
fi
sysctl -p >/dev/null 2>&1 || true
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow __PORT_TCP__/tcp >/dev/null 2>&1; ufw allow __PORT_XHTTP__/tcp >/dev/null 2>&1
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=__PORT_TCP__/tcp >/dev/null 2>&1
  firewall-cmd --permanent --add-port=__PORT_XHTTP__/tcp >/dev/null 2>&1
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
say start
systemctl enable xray >/dev/null 2>&1 || true
systemctl restart xray >/dev/null 2>&1
sleep 2
systemctl is-active --quiet xray || fail service
# copy of the main entry (keys, friends) for "move to a new server" - kept encrypted on the owner's computer
echo "PULT_BACKUP:$(gzip -c /usr/local/etc/xray/config.json 2>/dev/null | base64 -w0 2>/dev/null)"
echo "PULT_RESULT:$UUID|$PUB|$SID|$XPATH|$IP6"
"""


# состояние своего сервера: нагрузка, память, место, трафик, работает ли Xray, сколько подключений
STATUS_SCRIPT = r"""#!/bin/bash
up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
load=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)
mem=$(free -m 2>/dev/null | awk '/^Mem:/ {print $3"/"$2}')
disk=$(df -h / 2>/dev/null | awk 'NR==2 {print $3"/"$2}')
iface=$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')
rx=0; tx=0
if [ -n "$iface" ] && [ -r /proc/net/dev ]; then
  rx=$(awk -v i="$iface:" '$1==i {print $2}' /proc/net/dev); tx=$(awk -v i="$iface:" '$1==i {print $10}' /proc/net/dev)
fi
xr=$(systemctl is-active xray 2>/dev/null)
conns=$(ss -tn state established 2>/dev/null | grep -cE ':(__PORT_TCP__|__PORT_XHTTP__)\b')
clients=$(grep -o '"id": *"[0-9a-fA-F-]\{36\}"' /usr/local/etc/xray/config.json 2>/dev/null | sort -u | wc -l)
xv=$(/usr/local/bin/xray version 2>/dev/null | head -n1 | awk '{print $2}')
echo "PULT_RESULT:${up:-0}|${load:-?}|${mem:-?}|${disk:-?}|${rx:-0}|${tx:-0}|${xr:-unknown}|${conns:-0}|${clients:-0}|${xv:-?}"
"""

# доступ для друга: отдельный пользователь (свой ключ UUID) в обоих входах; убрать — по UUID
FRIEND_SCRIPT = r"""#!/bin/bash
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
CFG=/usr/local/etc/xray/config.json
XRAY=/usr/local/bin/xray
[ -f "$CFG" ] && [ -x "$XRAY" ] || fail noxray
command -v python3 >/dev/null 2>&1 || { apt-get install -y -qq python3 >/dev/null 2>&1 || fail python; }
ACTION="__ACTION__"; TARGET="__UUID__"
NEW=$($XRAY uuid | tr -d ' \r')
[ "$ACTION" = "add" ] && TARGET="$NEW"
OUT=$(python3 - "$CFG" "$ACTION" "$TARGET" <<'PY'
import json, sys
path, action, uid = sys.argv[1:4]
cfg = json.load(open(path))
priv = sid = xpath = ""
for ib in cfg.get("inbounds", []):
    clients = ib.setdefault("settings", {}).setdefault("clients", [])
    if action == "add":
        c = {"id": uid}
        if ib.get("tag") == "reality":
            c["flow"] = "xtls-rprx-vision"
        clients.append(c)
    else:
        ib["settings"]["clients"] = [c for c in clients if c.get("id") != uid] or clients
    rs = ib.get("streamSettings", {}).get("realitySettings", {})
    priv = priv or rs.get("privateKey", "")
    sid = sid or (rs.get("shortIds") or [""])[0]
    xpath = xpath or ib.get("streamSettings", {}).get("xhttpSettings", {}).get("path", "").lstrip("/")
json.dump(cfg, open(path[:-5] + ".new.json", "w"), indent=1)
print(priv + "|" + sid + "|" + xpath)
PY
) || fail config
NEWCFG=/usr/local/etc/xray/config.new.json
$XRAY run -test -c "$NEWCFG" >/dev/null 2>&1 || { rm -f "$NEWCFG"; fail config; }
mv "$NEWCFG" "$CFG"
systemctl restart xray >/dev/null 2>&1
sleep 2
systemctl is-active --quiet xray || fail service
PRIV=${OUT%%|*}; REST=${OUT#*|}; SID=${REST%%|*}; XPATH=${REST#*|}
PUB=$($XRAY x25519 -i "$PRIV" | grep -iE 'public|password' | grep -vi 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \r')
IP6=""
grep -q '"listen": "::"' "$CFG" && IP6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^(f[cd]|fe80)' | head -n1)
# copy of the main entry (keys, friends) for "move to a new server" - kept encrypted on the owner's computer
echo "PULT_BACKUP:$(gzip -c /usr/local/etc/xray/config.json 2>/dev/null | base64 -w0 2>/dev/null)"
echo "PULT_RESULT:$TARGET|$PUB|$SID|$XPATH|$IP6"
"""


def status_script() -> str:
    return STATUS_SCRIPT.replace("__PORT_TCP__", str(PORT_TCP)).replace("__PORT_XHTTP__", str(PORT_XHTTP))


def friend_script(action: str, uuid: str = "") -> str:
    if action not in ("add", "remove") or (action == "remove" and not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid)):
        raise VpsError("неизвестное действие")
    return FRIEND_SCRIPT.replace("__ACTION__", action).replace("__UUID__", uuid if action == "remove" else "")


def parse_status(result: str) -> dict:
    """Строка состояния сервера → понятные поля (все значения проверяются)."""
    parts = result.split("|")
    if len(parts) not in (9, 10):  # 10-е поле (версия Xray) — с 1.35; старый ответ тоже понятен
        raise VpsError("сервер прислал непонятный ответ")
    num = lambda v: int(v) if re.fullmatch(r"[0-9]{1,18}", v) else 0  # noqa: E731
    clean = lambda v: re.sub(r"[^0-9A-Za-z./ ,:-]", "", v)[:40]  # noqa: E731
    ver = parts[9] if len(parts) == 10 else ""
    return {"uptime_s": num(parts[0]), "load": clean(parts[1]), "mem_mb": clean(parts[2]), "disk": clean(parts[3]),
            "rx": num(parts[4]), "tx": num(parts[5]), "xray": clean(parts[6]), "conns": num(parts[7]),
            "clients": num(parts[8]), "version": ver if re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}", ver) else ""}


# ---------- панель своего сервера (1.35): обновить Xray, перезапустить, перезагрузить ----------
# Обновление — официальным установщиком: он заменяет только программу Xray, настройки и ключи не трогает
# (config.json пишется им, только если папки настроек ещё нет). Новая версия проверяет все настройки сервера
# (основные, DNS-туннель, новые протоколы); не приняла — возвращается старая.

UPDATE_SCRIPT = r"""#!/bin/bash
# Enigma: updates Xray with the official XTLS installer. Keys and settings stay as they are.
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
X=/usr/local/bin/xray
[ -x "$X" ] || fail noxray
command -v curl >/dev/null 2>&1 || fail install
ver() { "$X" version 2>/dev/null | head -n1 | awk '{print $2}'; }
restart_all() {
  systemctl restart xray >/dev/null 2>&1
  for s in vedomyj-xdns vedomyj-proto vedomyj-icmp; do
    systemctl is-enabled --quiet "$s" 2>/dev/null && systemctl restart "$s" >/dev/null 2>&1
  done
}
OLD=$(ver)
say update
cp -f "$X" /usr/local/bin/xray.enigma-old || fail install
XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh
ok=0
for a in 1 2 3; do
  bash -c "$(curl -fsSL --retry 3 $XI)" @ install >/tmp/enigma-xray-update.log 2>&1 && { ok=1; break; }
  sleep 5
done
if [ "$ok" != 1 ]; then
  # the GitHub API refused (rate limit): take the latest tag from the releases page, without the API
  TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/XTLS/Xray-core/releases/latest | sed 's#.*/tag/##')
  case "$TAG" in v[0-9]*) bash -c "$(curl -fsSL --retry 3 $XI)" @ install --version "$TAG" >>/tmp/enigma-xray-update.log 2>&1 && ok=1 ;; esac
fi
if [ "$ok" != 1 ] || [ ! -x "$X" ]; then
  tail -n 15 /tmp/enigma-xray-update.log 2>/dev/null | sed 's/^/PULT_LOG:/'
  [ -x "$X" ] || cp -f /usr/local/bin/xray.enigma-old "$X"
  rm -f /usr/local/bin/xray.enigma-old; restart_all; fail install
fi
say check
bad=0
for c in /usr/local/etc/xray/config.json /usr/local/etc/xray-xdns/config.json /usr/local/etc/xray-proto/config.json /usr/local/etc/xray-icmp/config.json; do
  [ -f "$c" ] || continue
  XRAY_LOCATION_ASSET=/usr/local/share/xray "$X" run -test -c "$c" >/dev/null 2>&1 || bad=1
done
if [ "$bad" = 1 ]; then
  cp -f /usr/local/bin/xray.enigma-old "$X"; rm -f /usr/local/bin/xray.enigma-old; restart_all; fail newconfig
fi
rm -f /usr/local/bin/xray.enigma-old
# 1.38.3: the main entry also on IPv6 (spare address); config with IPv6 not accepted - left as it was
M=/usr/local/etc/xray/config.json
IP6=""
if grep -q . /proc/net/if_inet6 2>/dev/null && [ -f "$M" ]; then
  if ! grep -q '"listen": "::"' "$M"; then
    cp -f "$M" "$M.enigma-v4"
    python3 - "$M" <<'PY' 2>/dev/null || cp -f "$M.enigma-v4" "$M"
import json, sys
p = sys.argv[1]
cfg = json.load(open(p))
for ib in cfg.get("inbounds", []):
    if ib.get("tag") in ("reality", "xhttp") and ib.get("listen") == "0.0.0.0":
        ib["listen"] = "::"
json.dump(cfg, open(p, "w"), indent=1)
PY
    XRAY_LOCATION_ASSET=/usr/local/share/xray "$X" run -test -c "$M" >/dev/null 2>&1 || cp -f "$M.enigma-v4" "$M"
    rm -f "$M.enigma-v4"
  fi
  grep -q '"listen": "::"' "$M" && \
    IP6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^(f[cd]|fe80)' | head -n1)
fi
say start
restart_all
sleep 2
systemctl is-active --quiet xray || fail service
# copy of the main entry (keys, friends) for "move to a new server" - kept encrypted on the owner's computer
echo "PULT_BACKUP:$(gzip -c /usr/local/etc/xray/config.json 2>/dev/null | base64 -w0 2>/dev/null)"
echo "PULT_RESULT:${OLD:-?}|$(ver)|$IP6"
"""

RESTART_SCRIPT = r"""#!/bin/bash
# Enigma: restarts Xray (and the extra Enigma services, if they are on).
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
[ -x /usr/local/bin/xray ] || fail noxray
systemctl restart xray >/dev/null 2>&1
for s in vedomyj-xdns vedomyj-proto vedomyj-icmp; do
  systemctl is-enabled --quiet "$s" 2>/dev/null && systemctl restart "$s" >/dev/null 2>&1
done
sleep 2
systemctl is-active --quiet xray || fail service
echo "PULT_RESULT:ok"
"""

# перезагрузка в фоне через 3 секунды — чтобы ssh успел получить ответ и закрыться
REBOOT_SCRIPT = r"""#!/bin/bash
# Enigma: reboots the server.
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
echo "PULT_RESULT:ok"
nohup setsid sh -c 'sleep 3; systemctl reboot || reboot' >/dev/null 2>&1 </dev/null &
exit 0
"""



def panel_script(action: str) -> str:
    """Скрипт для кнопки панели сервера: update | restart | reboot."""
    scripts = {"update": UPDATE_SCRIPT, "restart": RESTART_SCRIPT, "reboot": REBOOT_SCRIPT}
    if action not in scripts:
        raise VpsError("неизвестное действие")
    return scripts[action]


# 1.38.5: «Выход через WARP» — сайты и приложения видят не адрес сервера, а адрес Cloudflare. Российское
# приложение, пущенное через VPN, сообщит своим серверам чужой адрес (бан его не трогает вход), сканер по нему
# сервер не найдёт. Сервер сам регистрирует бесплатный WARP (закрытый ключ не покидает сервер), сначала
# проверяет его отдельным процессом Xray (trace Cloudflare: warp=on) и только потом меняет свой конфиг;
# не завелось — конфиг прежний. «off» убирает выход WARP (ключ WARP остаётся на сервере для следующего раза).
WARP_TAG = "warp-exit"
WARP_ERRORS = {
    "warpreg": "Cloudflare не выдал WARP этому серверу (сеть сервера не пускает к Cloudflare или лимит) — попробуй позже.",
    "warptest": "WARP с сервера не заработал (Cloudflare не ответил «warp=on») — конфиг сервера не менялся.",
    "warpapply": "Новый конфиг Xray не запустился — вернул прежний.",
}
WARP_STEPS = {"warp": "Подключаю сервер к WARP и проверяю его", "warpapply": "Меняю выход сервера и перезапускаю Xray"}

WARP_EXIT_SCRIPT = r"""#!/bin/bash
# Enigma: outbound via Cloudflare WARP on the server (sites see a Cloudflare address, not this server)
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
CFG=/usr/local/etc/xray/config.json
ACC=/usr/local/etc/xray/warp-exit.json
NEWCFG=/usr/local/etc/xray/config.new.json
XRAY=/usr/local/bin/xray
[ -f "$CFG" ] && [ -x "$XRAY" ] || fail noxray
command -v python3 >/dev/null 2>&1 || apt-get install -y -qq python3 >/dev/null 2>&1 || dnf install -y -q python3 >/dev/null 2>&1
command -v python3 >/dev/null 2>&1 || fail python
ACTION="__ACTION__"
say warp
OUT=$(python3 - "$ACTION" "$CFG" "$ACC" "$XRAY" <<'PY'
import datetime, json, os, re, socket, ssl, subprocess, sys, time, urllib.request
action, cfg_path, acc_path, xray = sys.argv[1:5]
TAG = "__TAG__"

def drop(cfg):
    cfg["outbounds"] = [o for o in cfg.get("outbounds", []) if o.get("tag") != TAG]
    r = cfg.setdefault("routing", {})
    r["rules"] = [x for x in r.get("rules", []) if x.get("outboundTag") != TAG]

def outbound(acc):
    return {"tag": TAG, "protocol": "wireguard",
            "settings": {"secretKey": acc["private_key"],
                         "address": [a for a in (acc["v4"] + "/32", acc["v6"] + "/128" if acc.get("v6") else "") if a],
                         "peers": [{"publicKey": acc["peer"], "endpoint": "__ENDPOINT__", "keepAlive": 25}],
                         "mtu": 1280, "noKernelTun": True}}

def register():
    out = subprocess.run([xray, "wg"], capture_output=True, text=True, timeout=20).stdout
    priv = re.search(r"Private\s*Key:\s*(\S+)", out, re.I)
    pub = re.search(r"(?:Public\s*Key|Password)[^:]*:\s*(\S+)", out, re.I)
    if not priv or not pub:
        return None
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    body = json.dumps({"key": pub.group(1), "install_id": "", "fcm_token": "", "tos": now, "model": "PC",
                       "serial_number": "", "os_version": "16.0.0", "key_type": "curve25519",
                       "tunnel_type": "wireguard", "locale": "en_US"}).encode()
    hdr = {"Content-Type": "application/json; charset=UTF-8", "User-Agent": "__UA__",
           "CF-Client-Version": "__CV__", "Accept-Encoding": "identity"}
    ctx = ssl.create_default_context()
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    for host in ("api.cloudflareclient.com", "api.devices.cloudflare.com"):
        url = "https://%s/__API__/reg" % host
        try:
            req = urllib.request.Request(url, data=body, headers=hdr, method="POST")
            r = json.loads(urllib.request.urlopen(req, timeout=15, context=ctx).read(1 << 16).decode())
            r = r.get("result", r)
            c = r.get("config") or {}
            a = (c.get("interface") or {}).get("addresses") or {}
            acc = {"private_key": priv.group(1), "peer": ((c.get("peers") or [{}])[0] or {}).get("public_key", ""),
                   "v4": a.get("v4", ""), "v6": a.get("v6", "")}
            if not (r.get("id") and r.get("token") and acc["peer"] and acc["v4"]):
                continue
            if not (r.get("warp_enabled") or (r.get("account") or {}).get("warp_enabled")):
                h2 = dict(hdr, Authorization="Bearer " + r["token"])
                req = urllib.request.Request(url + "/" + r["id"], data=b'{"warp_enabled": true}', headers=h2,
                                             method="PATCH")
                urllib.request.urlopen(req, timeout=15, context=ctx).read()
            return acc
        except Exception:
            continue
    return None

def test(acc):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    path = "/tmp/pult-warp-test.json"
    json.dump({"log": {"loglevel": "none"},
               "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}],
               "outbounds": [outbound(acc)]}, open(path, "w"))
    p = subprocess.Popen([xray, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ip = ""
    try:
        for _ in range(6):
            time.sleep(3)
            r = subprocess.run(["curl", "-s", "--max-time", "8", "--socks5-hostname", "127.0.0.1:%d" % port,
                                "https://1.1.1.1/cdn-cgi/trace"], capture_output=True, text=True)
            if re.search(r"^warp=(on|plus)\s*$", r.stdout, re.M):
                m = re.search(r"^ip=(\S+)", r.stdout, re.M)
                ip = m.group(1) if m else "?"
                break
    finally:
        p.terminate()
        try:
            p.wait(5)
        except Exception:
            p.kill()
        os.remove(path)
    return ip

cfg = json.load(open(cfg_path))
if action == "on" and os.path.isfile(acc_path) and any(o.get("tag") == TAG for o in cfg.get("outbounds", [])):
    print("SAME:")
    sys.exit(0)
drop(cfg)
ip = ""
if action == "on":
    acc = None
    if os.path.isfile(acc_path):
        try:
            acc = json.load(open(acc_path))
        except Exception:
            acc = None
    if not acc or not test(acc):
        acc = register()
        if not acc:
            print("ERR:warpreg"); sys.exit(0)
        fd = os.open(acc_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(acc, f)
    ip = test(acc)
    if not ip:
        print("ERR:warptest"); sys.exit(0)
    cfg.setdefault("outbounds", []).append(outbound(acc))
    cfg["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": TAG})
json.dump(cfg, open(cfg_path[:-5] + ".new.json", "w"), indent=1)
print("OK:" + ip)
PY
)
case "$OUT" in
  SAME:*) echo "PULT_RESULT:on|"; exit 0 ;;
  ERR:*) rm -f "$NEWCFG"; fail "${OUT#ERR:}" ;;
  OK:*) ;;
  *) rm -f "$NEWCFG"; fail python ;;
esac
say warpapply
cp "$CFG" "$CFG.bak-warp"
if ! $XRAY run -test -c "$NEWCFG" >/dev/null 2>&1; then
  $XRAY run -test -c "$NEWCFG" 2>&1 | grep -iv "key" | tail -3 >&2; rm -f "$NEWCFG"; fail warpapply
fi
mv "$NEWCFG" "$CFG"
systemctl restart xray >/dev/null 2>&1
sleep 2
if ! systemctl is-active --quiet xray; then
  journalctl -u xray -n 6 --no-pager 2>/dev/null | grep -iv "key" | tail -4 >&2
  cp "$CFG.bak-warp" "$CFG"; systemctl restart xray >/dev/null 2>&1; fail warpapply
fi
echo "PULT_BACKUP:$(gzip -c "$CFG" 2>/dev/null | base64 -w0 2>/dev/null)"
echo "PULT_RESULT:$ACTION|${OUT#OK:}"
"""


ERRORS.update(WARP_ERRORS)
STEPS.update(WARP_STEPS)


def warp_exit_script(on: bool) -> str:
    """Скрипт «Выход через WARP» (on) или «Выход напрямую» (off) для своего сервера."""
    from . import warp
    return (WARP_EXIT_SCRIPT.replace("__ACTION__", "on" if on else "off").replace("__TAG__", WARP_TAG)
            .replace("__ENDPOINT__", "162.159.192.1:2408").replace("__API__", warp.API_VERSION)
            .replace("__CV__", warp.CLIENT_VERSION).replace("__UA__", warp.USER_AGENT))


def parse_warp_exit(result: str) -> tuple[bool, str]:
    """«on|<адрес Cloudflare>» или «off|» → (включён, адрес выхода)."""
    act, _, ip = (result or "").strip().partition("|")
    if act not in ("on", "off"):
        raise VpsError("сервер ответил непонятно")
    return act == "on", (ip if act == "on" and re.fullmatch(r"[0-9a-fA-F.:]{3,45}", ip or "") else "")


# 1.39.3: «Подписка» своего сервера — короткая ссылка https://<адрес>:<порт>/<метка>, которая сама обновляется у
# тебя и у друзей: программа после каждой перемены (новый способ, переезд, ключ друга, расписание) кладёт на сервер
# свежий список, а приложение (Enigma, Happ, v2rayNG, Hiddify…) забирает его само. HTTPS с сертификатом
# Let's Encrypt на IP-адрес (короткоживущий, Caddy обновляет его сам) — провайдер не видит ключи внутри.
# Каждому — своя метка: у друга нет твоих ключей, удалил друга — его ссылка перестала отвечать.
SUB_PORT = 2096
SUB_ERRORS = {
    "subget": "Не скачался веб-сервер Caddy на сервер (GitHub недоступен с сервера) — попробуй позже.",
    "subsum": "Скачанный Caddy не совпал с контрольной суммой — не ставлю.",
    "subport": "Порт подписки на сервере занят другой программой.",
    "subrun": "Сервер подписки не запустился.",
}
SUB_STEPS = {"sub": "Ставлю подписку на сервер", "subfiles": "Обновляю списки подписки на сервере",
             "subcert": "Получаю сертификат для адреса сервера"}

SUB_SCRIPT = r"""#!/bin/bash
# Enigma: short self-updating subscription links served by Caddy (HTTPS, Let's Encrypt IP certificate)
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
PORT=__PORT__
HOST="__HOST__"
TLS="__TLS__"
D=/usr/local/etc/enigma-sub
W=/var/lib/enigma-sub/www
C=/usr/local/bin/enigma-caddy
mkdir -p "$D" "$W" /var/lib/enigma-sub/data
if [ ! -x "$C" ] || [ "__INSTALL__" = "1" ]; then
  say sub
  command -v curl >/dev/null 2>&1 || { apt-get install -y -qq curl >/dev/null 2>&1 || dnf install -y -q curl >/dev/null 2>&1; }
  case "$(uname -m)" in x86_64) A=amd64 ;; aarch64|arm64) A=arm64 ;; *) fail subget ;; esac
  V=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/caddyserver/caddy/releases/latest 2>/dev/null | sed 's|.*/tag/v||')
  printf '%s' "$V" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' || V=2.11.9
  B=https://github.com/caddyserver/caddy/releases/download/v$V
  T=$(mktemp -d)
  curl -fsSL --retry 3 -o "$T/c.tgz" "$B/caddy_${V}_linux_${A}.tar.gz" || fail subget
  curl -fsSL --retry 3 -o "$T/sums" "$B/caddy_${V}_checksums.txt" || fail subget
  WANT=$(grep " caddy_${V}_linux_${A}.tar.gz$" "$T/sums" | awk '{print $1}')
  HAVE=$(sha512sum "$T/c.tgz" | awk '{print $1}')
  [ -n "$WANT" ] && [ "$WANT" = "$HAVE" ] || fail subsum
  tar -xzf "$T/c.tgz" -C "$T" caddy || fail subget
  install -m 755 "$T/caddy" "$C"
  rm -rf "$T"
fi
cat > "$D/Caddyfile" <<CADDY
{
	admin off
	auto_https disable_redirects
	default_sni __SNI__
	storage file_system /var/lib/enigma-sub/data
}
https://$HOST:$PORT {
	tls __TLSBLOCK__
	root * $W
	header Content-Type "text/plain; charset=utf-8"
	header profile-update-interval "1"
	header Cache-Control "no-store"
	header -Server
	@has file
	handle @has {
		file_server
	}
	handle {
		respond 404
	}
}
CADDY
say subfiles
NEWW=$(mktemp -d)
while read -r TOK BODY; do
  printf '%s' "$TOK" | grep -qE '^[A-Za-z0-9]{10,40}$' || continue
  printf '%s' "$BODY" | grep -qE '^[A-Za-z0-9+/=]*$' || continue
  printf '%s' "$BODY" > "$NEWW/$TOK"
done <<'FILES'
__FILES__
FILES
chmod 644 "$NEWW"/* 2>/dev/null
rm -rf "$W.old"; mv "$W" "$W.old" 2>/dev/null; mv "$NEWW" "$W"; chmod 755 "$W"; rm -rf "$W.old"
if [ ! -f /etc/systemd/system/enigma-sub.service ] || [ "__INSTALL__" = "1" ]; then
  if ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE ":$PORT\$" && ! systemctl is-active --quiet enigma-sub; then fail subport; fi
  cat > /etc/systemd/system/enigma-sub.service <<UNIT
[Unit]
Description=Enigma subscription (Caddy)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$C run --config $D/Caddyfile --adapter caddyfile
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
Environment=XDG_DATA_HOME=/var/lib/enigma-sub/data XDG_CONFIG_HOME=/var/lib/enigma-sub/data

[Install]
WantedBy=multi-user.target
UNIT
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    ufw allow $PORT/tcp >/dev/null 2>&1; ufw allow 80/tcp >/dev/null 2>&1
  fi
  if command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port=$PORT/tcp >/dev/null 2>&1; firewall-cmd --permanent --add-port=80/tcp >/dev/null 2>&1
    firewall-cmd --reload >/dev/null 2>&1
  fi
  systemctl daemon-reload
  systemctl enable enigma-sub >/dev/null 2>&1
fi
if ! "$C" validate --config "$D/Caddyfile" --adapter caddyfile >/tmp/enigma-sub-validate.log 2>&1; then
  tail -n 5 /tmp/enigma-sub-validate.log | tr -cd '[:print:]\n' | sed 's/^/LOG: /'
  fail subrun
fi
systemctl restart enigma-sub
sleep 2
if ! systemctl is-active --quiet enigma-sub; then
  journalctl -u enigma-sub -n 8 --no-pager 2>/dev/null | tr -cd '[:print:]\n' | sed 's/^/LOG: /'
  fail subrun
fi
# short Enigma key: a second Caddy with its own long-lived self-signed certificate; the app checks it by fingerprint,
# so no Let's Encrypt and no port 80 are needed
PPORT=__PPORT__
PIN=""
PINWHY=""
if [ "$PPORT" != "0" ]; then
  command -v openssl >/dev/null 2>&1 || { apt-get install -y -qq openssl >/dev/null 2>&1 || dnf install -y -q openssl >/dev/null 2>&1; }
  if [ ! -s "$D/pin.crt" ] || [ ! -s "$D/pin.key" ]; then
    # 1.39.5: a random name - a fixed one ("enigma") let a scanner find every server set up by the app
    CNAME=$(openssl rand -hex 6 2>/dev/null); [ -n "$CNAME" ] || CNAME=srv
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7300 -subj "/CN=$CNAME" \
      -addext "subjectAltName=IP:__HOSTRAW__" -keyout "$D/pin.key" -out "$D/pin.crt" >/dev/null 2>&1
    chmod 600 "$D/pin.key"
  fi
  cat > "$D/Caddyfile.pin" <<CADDY
{
	admin off
	auto_https off
	default_sni __HOSTRAW__
	storage file_system /var/lib/enigma-sub/datapin
}
https://:$PPORT {
	tls $D/pin.crt $D/pin.key
	root * $W
	header Content-Type "text/plain; charset=utf-8"
	header profile-update-interval "1"
	header Cache-Control "no-store"
	header -Server
	@has file
	handle @has {
		file_server
	}
	handle {
		respond 404
	}
}
CADDY
  if [ ! -f /etc/systemd/system/enigma-subpin.service ] || [ "__INSTALL__" = "1" ]; then
    cat > /etc/systemd/system/enigma-subpin.service <<UNIT
[Unit]
Description=Enigma subscription, pinned (Caddy)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$C run --config $D/Caddyfile.pin --adapter caddyfile
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
Environment=XDG_DATA_HOME=/var/lib/enigma-sub/datapin XDG_CONFIG_HOME=/var/lib/enigma-sub/datapin

[Install]
WantedBy=multi-user.target
UNIT
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then ufw allow $PPORT/tcp >/dev/null 2>&1; fi
    if command -v firewall-cmd >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port=$PPORT/tcp >/dev/null 2>&1; firewall-cmd --reload >/dev/null 2>&1
    fi
    systemctl daemon-reload
    systemctl enable enigma-subpin >/dev/null 2>&1
  fi
  if [ ! -s "$D/pin.crt" ]; then
    PINWHY=nocert
  elif ! "$C" validate --config "$D/Caddyfile.pin" --adapter caddyfile >/tmp/enigma-subpin.log 2>&1; then
    PINWHY=config
  else
    if ss -Hltnp 2>/dev/null | grep -E ":$PPORT " | grep -qv enigma-caddy; then PINWHY=busy; fi
    systemctl restart enigma-subpin
    sleep 2
    if systemctl is-active --quiet enigma-subpin; then
      PIN=$(openssl x509 -in "$D/pin.crt" -outform DER 2>/dev/null | sha256sum | cut -c1-64)
      PINWHY=""
    else
      journalctl -u enigma-subpin -n 5 --no-pager 2>/dev/null | tr -cd '[:print:]\n' | sed 's/^/LOG: /'
      [ -n "$PINWHY" ] || PINWHY=start
    fi
  fi
  [ -n "$PIN" ] || tail -n 3 /tmp/enigma-subpin.log 2>/dev/null | tr -cd '[:print:]\n' | sed 's/^/LOG: /'
fi
say subcert
WHY=""
if [ "$TLS" = "acme" ] && command -v ss >/dev/null 2>&1; then
  P80=$(ss -Hltnp 'sport = :80' 2>/dev/null | grep -v enigma-caddy | grep -oE 'users:\(\("[^"]+' | head -1 | sed 's/.*"//')
  [ -n "$P80" ] && WHY="busy80:$(printf '%s' "$P80" | tr -cd 'A-Za-z0-9._-' | head -c 30)"
fi
CERT=no
for i in $(seq 1 30); do
  if curl -fsS __CURLK__ -o /dev/null --max-time 5 "https://$HOST:$PORT/__PROBE__"; then CERT=yes; break; fi
  sleep 3
done
if [ "$CERT" = "no" ] && [ -z "$WHY" ]; then
  J=$(journalctl -u enigma-sub -n 200 --no-pager 2>/dev/null)
  if printf '%s' "$J" | grep -qiE 'rateLimited|too many'; then WHY=ratelimit
  elif printf '%s' "$J" | grep -qiE 'Timeout during connect|Connection refused|connection.*timed out|firewall'; then WHY=closed80
  elif printf '%s' "$J" | grep -qiE 'address already in use'; then WHY=busy80:
  elif printf '%s' "$J" | grep -qiE 'acme|challenge|obtain'; then WHY=acme
  fi
fi
echo "PULT_RESULT:$PORT|$CERT|$WHY|$PPORT|$PIN|$PINWHY"
"""


def sub_token() -> str:
    """Метка ссылки подписки: 16 букв и цифр (~95 бит)."""
    import secrets
    abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "".join(secrets.choice(abc) for _ in range(16))


def sub_body(link_list: list[str]) -> str:
    """Содержимое подписки — список ссылок в base64 (формат, который понимают все приложения)."""
    return base64.b64encode("\n".join(link_list).encode("utf-8")).decode()


SUB_PIN_PORT = 2097


def sub_script(host: str, files: dict, port: int = SUB_PORT, install: bool = False, tls: str = "acme",
               pin_port: int = SUB_PIN_PORT) -> str:
    """files: {метка: [ссылки]}. tls — "acme" (Let's Encrypt, адрес IP) или "internal" (для проверки)."""
    if not re.fullmatch(r"[0-9a-fA-F.:]{3,45}", host or ""):
        raise VpsError("подписке нужен адрес сервера (IP)")
    lines, probe = [], ""
    for tok, lst in files.items():
        if not re.fullmatch(r"[A-Za-z0-9]{10,40}", tok):
            raise VpsError("неверная метка подписки")
        lines.append(f"{tok} {sub_body(lst)}")
        probe = probe or tok
    hp = f"[{host}]" if ":" in host else host
    block = "internal" if tls == "internal" else "{\n\t\tissuer acme {\n\t\t\tprofile shortlived\n\t\t}\n\t}"
    return (SUB_SCRIPT.replace("__PORT__", str(int(port))).replace("__HOST__", hp).replace("__TLSBLOCK__", block)
            .replace("__TLS__", tls).replace("__INSTALL__", "1" if install else "0")
            .replace("__CURLK__", "-k" if tls == "internal" else "").replace("__PROBE__", probe or "x").replace("__SNI__", host).replace("__HOSTRAW__", host).replace("__PPORT__", str(int(pin_port)))
            .replace("__FILES__", "\n".join(lines)))


def parse_sub_result(result: str) -> tuple[int, bool]:
    port, cert, _why = parse_sub_full(result)
    return port, cert


def parse_sub_full(result: str) -> tuple[int, bool, str]:
    """→ порт, есть ли сертификат, почему нет: "" | closed80 | busy80:<программа> | ratelimit | acme."""
    parts = (result or "").strip().split("|")
    port, cert = parts[0], parts[1] if len(parts) > 1 else ""
    why = parts[2] if len(parts) > 2 else ""
    if len(parts) > 3 and not re.fullmatch(r"[0-9]{1,5}", parts[3]):
        raise VpsError("сервер ответил непонятно")
    if len(parts) > 4 and not re.fullmatch(r"(|[0-9a-f]{64})", parts[4]):
        raise VpsError("сервер ответил непонятно")
    if len(parts) > 5 and parts[5] not in ("", "nocert", "config", "busy", "start"):
        raise VpsError("сервер ответил непонятно")
    if not re.fullmatch(r"[0-9]{2,5}", port) or cert not in ("yes", "no") or \
            not re.fullmatch(r"(|closed80|ratelimit|acme|busy80:[A-Za-z0-9._-]{0,30})", why):
        raise VpsError("сервер ответил непонятно")
    return int(port), cert == "yes", why


def parse_sub_pin(result: str) -> tuple[int, str]:
    """→ порт и отпечаток для короткого ключа Enigma (base64url первых 16 байт SHA-256 сертификата); "" — не вышло."""
    parts = (result or "").strip().split("|")
    if len(parts) < 5 or not re.fullmatch(r"[0-9]{2,5}", parts[3]) or not re.fullmatch(r"[0-9a-f]{64}", parts[4]):
        return 0, ""
    return int(parts[3]), pin_from_hex(parts[4])


def sub_pin_why(result: str) -> str:
    """Почему короткий ключ Enigma не появился — понятным текстом ("" — появился или неизвестно)."""
    parts = (result or "").strip().split("|")
    why = parts[5] if len(parts) > 5 else ""
    return {"nocert": "на сервере не создался сертификат (нет программы openssl)",
            "config": "Caddy не принял настройки ключа",
            "busy": f"порт {SUB_PIN_PORT} на сервере занят другой программой",
            "start": "служба ключа не запустилась"}.get(why, "")


def pin_from_hex(sha_hex: str) -> str:
    return base64.urlsafe_b64encode(bytes.fromhex(sha_hex)[:16]).decode().rstrip("=")


def enigma_key(host: str, pin_port: int, token: str, pin: str) -> str:
    """Короткий ключ Enigma: enigma://адрес:порт/метка#отпечаток. Только для Enigma (ПК и телефон)."""
    hp = f"[{host}]" if ":" in host else host
    return f"enigma://{hp}:{pin_port}/{token}#{pin}"


def sub_why_text(why: str) -> str:
    if why == "closed80":
        return ("Let's Encrypt не достучался до сервера по порту 80 — он закрыт у хостера. Открой входящий TCP 80 "
                "(и 2096) в панели хостера и нажми «Обновить».")
    if why.startswith("busy80"):
        prog = why[7:] or "другая программа"
        return (f"Порт 80 на сервере занят ({prog}) — сертификату он нужен. Останови эту программу или перенеси её "
                "с порта 80 и нажми «Обновить».")
    if why == "ratelimit":
        return "Let's Encrypt временно не выдаёт сертификат (слишком много попыток) — попробуй через час."
    return "Сертификат для адреса сервера ещё не получен — нажми «Обновить» через пару минут."


def sub_url(host: str, port: int, token: str) -> str:
    hp = f"[{host}]" if ":" in host else host
    return f"https://{hp}:{port}/{token}"


ERRORS.update(SUB_ERRORS)
STEPS.update(SUB_STEPS)


def parse_update(result: str) -> tuple[str, str, str]:
    """«старая|новая» версия Xray после обновления и (1.38.3) IPv6-адрес сервера, если вход слушает IPv6."""
    parts = result.split("|")
    rx = r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}"
    if len(parts) not in (2, 3) or not all(re.fullmatch(rx, p) or p == "?" for p in parts[:2]):
        raise VpsError("сервер прислал непонятный ответ")
    return parts[0], parts[1], (ipv6_of(parts[2]) if len(parts) == 3 else "")


# ---------- вход без пароля (1.35) ----------
# Программа один раз создаёт пару ключей ed25519. Закрытый ключ остаётся на компьютере (в Windows зашифрован
# так, что прочитать его может только этот пользователь), на диск в открытом виде попадает лишь на время входа.
# Открытая часть дописывается на сервер при ближайшем входе по паролю. Не сработал ключ — снова окно пароля.

KEY_COMMENT = "enigma"
_RX_PUBKEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]{60,80}={0,2} " + KEY_COMMENT)

KEY_SNIPPET = r"""
# Enigma: passwordless login from this computer (only the public key is added here)
if [ -n "$HOME" ] && mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" && touch "$HOME/.ssh/authorized_keys" \
   && chmod 600 "$HOME/.ssh/authorized_keys"; then
  grep -qxF '__KEY__' "$HOME/.ssh/authorized_keys" || echo '__KEY__' >> "$HOME/.ssh/authorized_keys"
  command -v restorecon >/dev/null 2>&1 && restorecon -R "$HOME/.ssh" >/dev/null 2>&1
  grep -qxF '__KEY__' "$HOME/.ssh/authorized_keys" && echo "PULT_KEY:ok"
fi
"""

KEY_REMOVE_SCRIPT = r"""#!/bin/bash
# Enigma: removes this computer's key (passwordless login) from the server.
A="$HOME/.ssh/authorized_keys"
if [ -f "$A" ]; then
  grep -vxF '__KEY__' "$A" > "$A.enigma-tmp"
  cat "$A.enigma-tmp" > "$A"; rm -f "$A.enigma-tmp"
fi
grep -qxF '__KEY__' "$A" 2>/dev/null && { echo "PULT_ERROR:key"; exit 1; }
echo "PULT_RESULT:ok"
"""


def check_pubkey(pub: str) -> str:
    pub = (pub or "").strip()
    if not _RX_PUBKEY.fullmatch(pub):
        raise VpsError("неверный ключ для входа")
    return pub


def with_key(body: str, pub: str) -> str:
    """Скрипт + в начале — добавить открытый ключ на сервер (после строки #!, до любой проверки с exit)."""
    snippet = KEY_SNIPPET.replace("__KEY__", check_pubkey(pub))
    if body.startswith("#!"):
        first, _, rest = body.partition("\n")
        return f"{first}\n{snippet.lstrip(chr(10))}{rest}"
    return snippet.lstrip("\n") + body


def key_remove_script(pub: str) -> str:
    return KEY_REMOVE_SCRIPT.replace("__KEY__", check_pubkey(pub))


def key_installed(out_path: str) -> bool:
    try:
        with open(out_path, encoding="utf-8", errors="replace") as f:
            return any(line.strip() == "PULT_KEY:ok" for line in f)
    except OSError:
        return False


def keygen_path() -> str:
    found = shutil.which("ssh-keygen")
    if found:
        return found
    win = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "OpenSSH", "ssh-keygen.exe")
    return win if os.path.isfile(win) else ""


def make_key(tmp_dir: str) -> tuple[bytes, str]:
    """Новая пара ключей ed25519 → (закрытый ключ, открытый ключ одной строкой). Файлы сразу удаляются."""
    kg = keygen_path()
    if not kg:
        raise VpsError("нет ssh-keygen")
    os.makedirs(tmp_dir, exist_ok=True)
    path = os.path.join(tmp_dir, "enigma-new-key")
    for p in (path, path + ".pub"):
        if os.path.exists(p):
            os.remove(p)
    flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
    try:
        r = subprocess.run([kg, "-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f", path],
                           capture_output=True, timeout=30, creationflags=flags)
        if r.returncode != 0 or not os.path.isfile(path):
            raise VpsError("ssh-keygen не создал ключ")
        with open(path, "rb") as f:
            priv = f.read()
        with open(path + ".pub", encoding="ascii", errors="replace") as f:
            pub = check_pubkey(f.read())
    except (OSError, subprocess.SubprocessError) as exc:
        raise VpsError(f"ssh-keygen: {exc}") from None
    finally:
        for p in (path, path + ".pub"):
            try:
                os.remove(p)
            except OSError:
                pass
    if b"PRIVATE KEY" not in priv:
        raise VpsError("ssh-keygen не создал ключ")
    return priv, pub


def write_private_key(path: str, priv: bytes) -> None:
    """Закрытый ключ на время входа. ssh не возьмёт ключ, который могут читать другие, поэтому права
    ставятся до записи: в Windows — только текущий пользователь, иначе — 600."""
    if os.path.exists(path):
        os.remove(path)
    if IS_WINDOWS:
        open(path, "wb").close()
        user = os.environ.get("USERNAME", "")
        dom = os.environ.get("USERDOMAIN", "")
        who = f"{dom}\\{user}" if dom and user else user
        r = subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", f"{who}:F"], capture_output=True,
                           timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            os.remove(path)
            raise VpsError("не удалось закрыть доступ к ключу")
        with open(path, "r+b") as f:
            f.write(priv)
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(priv)


def start_batch(host: str, port: int, user: str, key_path: str, script_path: str, out_path: str, err_path: str,
                body: str) -> subprocess.Popen:
    """Вход по ключу без окна: BatchMode — ssh ничего не спрашивает; ключ не подошёл — сразу выходит (код 255)."""
    ssh = ssh_path()
    if not ssh:
        raise VpsError("В Windows не включён клиент OpenSSH")
    with open(script_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
    args = [ssh, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=15", "-o", "ConnectTimeout=15",
            "-i", key_path, "-p", str(port), f"{user}@{host}", "bash -s"]
    flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
    with open(script_path, "rb") as fin, open(out_path, "wb") as fout, open(err_path, "wb") as ferr:
        return subprocess.Popen(args, stdin=fin, stdout=fout, stderr=ferr, creationflags=flags)


# ---------- 1.39.3: пароль от сервера — в окне программы, без чёрного окна ssh ----------
# ssh запускается без окна; когда ему нужен пароль, он вызывает помощника (SSH_ASKPASS = pult/askpass.py через
# обёртку). Помощник получает пароль у программы по 127.0.0.1 с одноразовым токеном. Пароль живёт только в памяти,
# пока идёт вход, и не записывается ни на диск, ни в журнал.

class Askpass:
    """Одноразовая выдача пароля помощнику ssh. ask() — функция, которая спрашивает пароль у человека (или ''),
    её зовут, только когда ssh действительно попросил пароль."""

    def __init__(self, ask):
        import secrets
        import socket
        self._ask = ask
        self.token = secrets.token_hex(24)
        self.asked = 0          # сколько раз ssh просил пароль
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(1.0)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        import hmac
        import socket
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                conn.settimeout(10)
                got = b""
                while b"\n" not in got and len(got) < 200:
                    chunk = conn.recv(200)
                    if not chunk:
                        break
                    got += chunk
                if not hmac.compare_digest(got.split(b"\n")[0], self.token.encode()):
                    continue
                self.asked += 1
                conn.settimeout(None)
                pw = self._ask() or ""
                if pw:
                    conn.sendall(pw.encode("utf-8"))
                pw = ""
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def env(self, helper: str) -> dict:
        env = dict(os.environ)
        env.update({"SSH_ASKPASS": helper, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": env.get("DISPLAY") or ":0",
                    "ENIGMA_ASKPASS_PORT": str(self.port), "ENIGMA_ASKPASS_TOKEN": self.token})
        return env

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


def askpass_helper(work_dir: str) -> str:
    """Обёртка для SSH_ASKPASS (ssh принимает только путь к программе без параметров): .cmd в Windows, sh — иначе.
    Запускает pult/askpass.py встроенным Python. '' — нет помощника (тогда — прежнее окно ssh)."""
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.join(here, "askpass.py")
    py = sys.executable or ""
    if IS_WINDOWS:
        # python.exe, а не pythonw: ему нужен вывод; окна нет — он живёт в невидимой консоли ssh
        cand = os.path.join(os.path.dirname(py), "python.exe")
        py = cand if os.path.isfile(cand) else py
    if not (os.path.isfile(script) and py and os.path.isfile(py)):
        return ""
    os.makedirs(work_dir, exist_ok=True)
    if IS_WINDOWS:
        path = os.path.join(work_dir, "askpass.cmd")
        body = f'@echo off\r\nchcp 65001 >nul\r\n"{py}" -I "{script}"\r\n'
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(body)
    else:
        path = os.path.join(work_dir, "askpass.sh")
        q = lambda v: "'" + v.replace("'", "'\\''") + "'"  # noqa: E731
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"#!/bin/sh\nexec {q(py)} -I {q(script)}\n")
        os.chmod(path, 0o700)
    return path


def start_password(host: str, port: int, user: str, script_path: str, out_path: str, err_path: str, body: str,
                   ap: "Askpass", helper: str, remote: str = "bash -s") -> subprocess.Popen:
    """Вход по паролю без окна: пароль ssh берёт у помощника (а тот — у окна программы). Одна попытка пароля."""
    ssh = ssh_path()
    if not ssh:
        raise VpsError("В Windows не включён клиент OpenSSH: Параметры → Приложения → Дополнительные компоненты → "
                       "«Клиент OpenSSH».")
    with open(script_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
    args = [ssh, "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=15", "-o", "ConnectTimeout=20",
            "-o", "NumberOfPasswordPrompts=1", "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive", "-p", str(port), f"{user}@{host}", remote]
    flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
    kw = {} if IS_WINDOWS else {"start_new_session": True}  # без управляющего терминала — только помощник
    with open(script_path, "rb") as fin, open(out_path, "wb") as fout, open(err_path, "wb") as ferr:
        return subprocess.Popen(args, stdin=fin, stdout=fout, stderr=ferr, creationflags=flags, env=ap.env(helper), **kw)


def password_failure(err_path: str) -> str:
    """Почему не вошли по паролю: "pass" — пароль не подошёл, "hostkey", "net", "noask" — ssh не смог спросить
    (старый ssh без помощника), "" — непонятно."""
    try:
        with open(err_path, encoding="utf-8", errors="replace") as f:
            err = f.read(20000).lower()
    except OSError:
        return ""
    if "identification has changed" in err or "host key verification failed" in err:
        return "hostkey"
    if "read_passphrase" in err or "can't open /dev/tty" in err or "askpass" in err:
        return "noask"
    if "permission denied" in err or "no more authentication methods" in err or "too many authentication" in err:
        return "pass"
    if any(x in err for x in ("timed out", "connection refused", "no route", "could not resolve", "network is unreachable",
                              "connection reset", "connection closed")):
        return "net"
    return ""


def forget_hostkey(host: str, port: int = 22) -> None:
    """Убрать отпечаток сервера из known_hosts этого пользователя (ssh-keygen -R). Ошибки — молча."""
    kg = keygen_path()
    if not kg or not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}|[0-9A-Fa-f:]{2,39}", host or ""):
        return
    name = host if int(port) == 22 else f"[{host}]:{int(port)}"
    try:
        subprocess.run([kg, "-R", name], capture_output=True, timeout=20,
                       creationflags=subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass


def batch_failure(err_path: str) -> str:
    """Почему не вошли по ключу: "key" — ключ не принят (тогда окно пароля), "hostkey" — сменился ключ сервера,
    "net" — сервер не отвечает, "" — непонятно."""
    try:
        with open(err_path, encoding="utf-8", errors="replace") as f:
            err = f.read(20000).lower()
    except OSError:
        return ""
    if "identification has changed" in err or "host key verification failed" in err:
        return "hostkey"
    if "permission denied" in err or "no more authentication methods" in err or "too many authentication" in err:
        return "key"
    if any(x in err for x in ("timed out", "connection refused", "no route", "could not resolve", "network is unreachable",
                              "connection reset", "connection closed")):
        return "net"
    return ""


class VpsError(RuntimeError):
    pass


_KEYGEN = """UUID=$($XRAY uuid | tr -d ' \\r\\n')
KEYS=$($XRAY x25519)
PRIV=$(echo "$KEYS" | grep -i 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \\r')
PUB=$(echo "$KEYS" | grep -iE 'public|password' | grep -vi 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \\r')
SID=$(openssl rand -hex 8)
XPATH=$(openssl rand -hex 6)"""


def script(preset: dict | None = None) -> str:
    """Скрипт мастера. preset (1.38.3, «Переезд сервера») — ключи прежнего сервера из его копии: новый сервер
    получает те же ключи и тех же друзей, у всех меняется только адрес. Значения проверены preset_from_backup."""
    body = SCRIPT
    sni = SNI
    if preset:
        assert body.count(_KEYGEN) == 1
        body = body.replace(_KEYGEN, (
            f'UUID="{preset["uuid"]}"\nPRIV="{preset["priv"]}"\n'
            f"PUB=$($XRAY x25519 -i \"$PRIV\" | grep -iE 'public|password' | grep -vi 'private' | head -n1 "
            f"| sed 's/.*: *//' | tr -d ' \\r')\n"
            f'SID="{preset["sid"]}"\nXPATH="{preset["xpath"]}"'))
        extra_r = "".join(f', {{"id": "{u}", "flow": "xtls-rprx-vision"}}' for u in preset["friends"])
        extra_x = "".join(f', {{"id": "{u}"}}' for u in preset["friends"])
        body = body.replace('"clients": [{"id": "$UUID", "flow": "xtls-rprx-vision"}]',
                            f'"clients": [{{"id": "$UUID", "flow": "xtls-rprx-vision"}}{extra_r}]', 1)
        body = body.replace('"clients": [{"id": "$UUID"}]', f'"clients": [{{"id": "$UUID"}}{extra_x}]', 1)
        sni = preset["sni"]
    return (body.replace("__PORT_TCP__", str(PORT_TCP)).replace("__PORT_XHTTP__", str(PORT_XHTTP))
            .replace("__SNI__", sni))


# ---------- «Переезд сервера» (1.38.3): копия ключей основного входа ----------
# Пока сервер доступен, программа держит у себя (зашифрованной) копию настроек основного входа: ключи Reality,
# свой ключ и ключи друзей. Сервер заблокировали — новый VPS ставится с теми же ключами: у тебя и у друзей
# в ссылках меняется только адрес. Остальное (свой протокол, «Расписание», ICMP, DNS-туннель, AmneziaWG) на новом
# сервере ставится заново, кнопками, как в первый раз.

BACKUP_SCRIPT = r"""#!/bin/bash
# Enigma: a copy of the main entry settings (keys, friends) - kept encrypted on the owner's computer for a move
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
C=/usr/local/etc/xray/config.json
[ -f "$C" ] || fail noxray
command -v gzip >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1 || fail install
echo "PULT_RESULT:$(gzip -c "$C" | base64 -w0)"
"""


def backup_script() -> str:
    return BACKUP_SCRIPT


def reality_public(priv: str) -> str:
    """Открытый ключ REALITY (base64url без «=») из закрытого — та же X25519, что у WireGuard."""
    from . import warp
    raw = base64.urlsafe_b64decode(priv + "=" * (-len(priv) % 4))
    if len(raw) != 32:
        raise VpsError("в копии нет ключей основного входа")
    return base64.urlsafe_b64encode(warp.x25519(raw, (9).to_bytes(32, "little"))).decode().rstrip("=")


def links_from_backup(host: str, cfg: dict, name: str, ip6: str = "") -> list[str]:
    """1.39.2: основные подключения своего сервера заново — из его настроек (ключи те же, ничего не меняется)."""
    p = preset_from_backup(cfg)
    res = f"{p['uuid']}|{reality_public(p['priv'])}|{p['sid']}|{p['xpath']}" + (f"|{ip6}" if ip6 else "")
    return make_links(host, res, name, sni=p["sni"])


def parse_backup(result: str) -> dict:
    """Ответ BACKUP_SCRIPT → настройки основного входа (проверено, что это они и что ключи на месте)."""
    import base64
    import gzip
    import json
    try:
        raw = gzip.decompress(base64.b64decode(result.strip(), validate=True))
        if len(raw) > 1 << 20:
            raise ValueError
        cfg = json.loads(raw.decode("utf-8"))
    except (ValueError, OSError):
        raise VpsError("сервер прислал непонятный ответ") from None
    preset_from_backup(cfg)  # бросит VpsError, если ключей нет
    return cfg


def parse_backup_json(data: bytes) -> dict:
    """Расшифрованная копия из файла программы → настройки (с той же проверкой ключей)."""
    import json
    try:
        cfg = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise VpsError("копия ключей повреждена") from None
    preset_from_backup(cfg)
    return cfg


def preset_from_backup(cfg: dict) -> dict:
    """Из копии настроек — ключи для переезда; каждое значение — по строгому шаблону (они попадут в скрипт)."""
    try:
        ib = {x.get("tag"): x for x in cfg["inbounds"]}
        rl, xh = ib["reality"], ib["xhttp"]
        rs = rl["streamSettings"]["realitySettings"]
        clients = [c["id"] for c in rl["settings"]["clients"]]
        preset = {"uuid": clients[0], "priv": rs["privateKey"], "sid": (rs.get("shortIds") or [""])[0],
                  "xpath": xh["streamSettings"]["xhttpSettings"]["path"].lstrip("/"),
                  "sni": (rs.get("serverNames") or [SNI])[0], "friends": clients[1:]}
    except (KeyError, IndexError, TypeError, AttributeError):
        raise VpsError("в копии нет ключей основного входа") from None
    ok = (re.fullmatch(_RX_UUID, preset["uuid"]) and re.fullmatch(r"[A-Za-z0-9_\-]{40,50}", preset["priv"])
          and re.fullmatch(r"[0-9a-f]{2,16}", preset["sid"]) and re.fullmatch(r"[0-9a-f]{4,32}", preset["xpath"])
          and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", preset["sni"]) and len(preset["friends"]) <= 64
          and all(isinstance(u, str) and re.fullmatch(_RX_UUID, u) for u in preset["friends"]))
    if not ok:
        raise VpsError("в копии нет ключей основного входа")
    return preset


# ---------- мост через российский сервер (1.23) ----------
# Российский VPS принимает подключение (маскировка под российский сайт — такие адреса пускают и «белые списки»)
# и передаёт его на твой основной сервер за границей. Российские сайты он открывает сам, напрямую.

RU_SNI = "vk.com"
BRIDGE_NAME = "Мост (белые списки)"
_RX_UUID = r"[0-9a-fA-F-]{36}"
_RX_PUB = r"[A-Za-z0-9_\-]{40,50}"
_RX_SID = r"[0-9a-f]{0,16}"
_RX_HOST = r"[A-Za-z0-9.\-]{1,253}|[0-9A-Fa-f:]{2,39}"
_RX_SNI = r"[a-z0-9.\-]{3,100}"


def parse_forward(link: str) -> dict:
    """Ссылка основного сервера (VLESS + Reality) → куда мосту передавать трафик. Всё проверяется по шаблонам:
    эти значения попадают в скрипт для сервера."""
    from urllib.parse import parse_qs, unquote, urlsplit
    u = urlsplit((link or "").strip())
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    host = (u.hostname or "").strip("[]")
    try:
        port = u.port or PORT_TCP
    except ValueError:
        raise VpsError("у основного сервера нет подходящего входа (нужен VLESS + Reality, как делает мастер)") from None
    fwd = {"address": host, "port": port, "uuid": unquote(u.username or ""), "pbk": q.get("pbk", ""),
           "sid": q.get("sid", ""), "sni": q.get("sni", ""), "flow": q.get("flow", "")}
    if u.scheme != "vless" or q.get("security") != "reality" or q.get("type", "tcp") != "tcp" \
            or not re.fullmatch(_RX_HOST, host) or not re.fullmatch(_RX_UUID, fwd["uuid"]) \
            or not re.fullmatch(_RX_PUB, fwd["pbk"]) or not re.fullmatch(_RX_SID, fwd["sid"]) \
            or not re.fullmatch(_RX_SNI, fwd["sni"]) or fwd["flow"] not in ("", "xtls-rprx-vision") \
            or not 1 <= int(fwd["port"]) <= 65535:
        raise VpsError("у основного сервера нет подходящего входа (нужен VLESS + Reality, как делает мастер)")
    return fwd


def parse_forward_proto(link: str) -> dict:
    """1.36: ссылка своего протокола основного сервера (вариант QUIC или HTTPS) → куда мосту передавать трафик.
    Выход берётся как его собирает программа (links.parse_link) и упорядочивается (одинаково на телефоне); в нём
    не должно быть знаков, которые оболочка поймёт по-своему (скрипт пишет настройки через <<JSON)."""
    import json
    from . import dialect, links as links_mod
    try:
        srv = links_mod.parse_link(link or "")
    except Exception:  # noqa: BLE001
        srv = None
    kind = dialect.kind(srv) if srv else ""
    bad = VpsError("у основного сервера нет подходящего варианта своего протокола (нужен QUIC или HTTPS)")
    if kind not in ("quic", "https") or not re.fullmatch(_RX_HOST, (srv.address or "").strip("[]")):
        raise bad
    ob = dict(srv.outbound, tag="abroad")
    text = json.dumps(ob, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    if re.search(r"[$`\\]", text) or "\nJSON" in text:
        raise bad
    return {"outbound": json.loads(text), "kind": kind, "address": srv.address}


def bridge_config(uuid: str, priv: str, sid: str, xpath: str, fwd: dict, sni: str = RU_SNI,
                  port_tcp: int = PORT_TCP, port_xhttp: int = PORT_XHTTP, listen: str = "0.0.0.0") -> dict:
    """Настройки Xray моста. В скрипт идут с переменными оболочки ($UUID…), в проверку на GitHub — с настоящими."""
    reality = {"dest": f"{sni}:443", "serverNames": [sni], "privateKey": priv, "shortIds": [sid]}
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}
    if fwd.get("outbound"):  # 1.36: на основной сервер — своим протоколом (QUIC или HTTPS)
        abroad = fwd["outbound"]
    else:
        user = {"id": fwd["uuid"], "encryption": "none"}
        if fwd.get("flow"):
            user["flow"] = fwd["flow"]
        abroad = {"tag": "abroad", "protocol": "vless",
                  "settings": {"vnext": [{"address": fwd["address"], "port": int(fwd["port"]), "users": [user]}]},
                  "streamSettings": {"network": "tcp", "security": "reality",
                                     "realitySettings": {"serverName": fwd["sni"], "publicKey": fwd["pbk"],
                                                         "shortId": fwd["sid"], "fingerprint": "chrome"}}}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "reality", "listen": listen, "port": port_tcp, "protocol": "vless",
             "settings": {"clients": [{"id": uuid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
             "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality}, "sniffing": sniff},
            {"tag": "xhttp", "listen": listen, "port": port_xhttp, "protocol": "vless",
             "settings": {"clients": [{"id": uuid}], "decryption": "none"},
             "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": f"/{xpath}"}, "security": "reality",
                                "realitySettings": dict(reality)}, "sniffing": sniff},
        ],
        "outbounds": [
            abroad,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
            {"type": "field", "domain": ["domain:ru", "domain:su", "domain:xn--p1ai"], "outboundTag": "direct"},
            {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
            {"type": "field", "network": "tcp,udp", "outboundTag": "abroad"},
        ]},
    }


def bridge_script(fwd: dict, sni: str = RU_SNI) -> str:
    """Скрипт для российского сервера: тот же, что для основного, но с настройками моста."""
    import json
    if not re.fullmatch(_RX_SNI, sni):
        raise VpsError("неверный адрес сайта для маскировки")
    cfg = json.dumps(bridge_config("$UUID", "$PRIV", "$SID", "$XPATH", fwd, sni), separators=(",", ":"), ensure_ascii=True)
    start = SCRIPT.index("cat > /usr/local/etc/xray/config.json <<JSON\n") + len("cat > /usr/local/etc/xray/config.json <<JSON\n")
    end = SCRIPT.index("\nJSON\n", start)
    body = SCRIPT[:start] + cfg + SCRIPT[end:]
    return (body.replace("__PORT_TCP__", str(PORT_TCP)).replace("__PORT_XHTTP__", str(PORT_XHTTP))
            .replace("__SNI__", sni).replace("(VLESS + Reality and XHTTP + Reality)", "(bridge: VLESS + Reality → main server)"))


def check_input(host: str, port, user: str) -> tuple[str, int, str]:
    host = (host or "").strip().strip("[]")
    user = (user or "root").strip()
    try:
        port = int(port or 22)
    except (TypeError, ValueError):
        raise VpsError("Порт SSH — это число, обычно 22.") from None
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}|[0-9A-Fa-f:]{2,39}", host) or not 1 <= port <= 65535:
        raise VpsError("Впиши адрес сервера (IP из письма хостинга), например 203.0.113.10.")
    if not re.fullmatch(r"[a-z_][a-z0-9_\-]{0,31}", user):
        raise VpsError("Неверное имя пользователя — обычно это root.")
    return host, port, user


def ssh_path() -> str:
    found = shutil.which("ssh")
    if found:
        return found
    win = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "OpenSSH", "ssh.exe")
    return win if os.path.isfile(win) else ""


WINDOW_TITLE = "Enigma - ssh"


def bring_to_front(title: str, wait: float = 4.0) -> bool:
    """1.36.3: окно ssh открывалось ЗА окном программы (Windows не даёт фоновой программе выводить окна вперёд) —
    человек его не видел. Ждём окно с нашим заголовком и выводим вперёд (нажатие Alt снимает этот запрет)."""
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
    except (OSError, AttributeError):
        return False
    # заголовок начинается с нашего: пока идёт ssh, cmd дописывает к нему команду
    proc_t = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    user32.GetWindowTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
    user32.IsWindowVisible.argtypes = [ctypes.c_void_p]

    def find() -> int:
        found: list = []

        def check(hwnd, _lp):
            buf = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, buf, 256)
            if buf.value.startswith(title) and user32.IsWindowVisible(hwnd):
                found.append(hwnd)
                return False
            return True
        user32.EnumWindows(proc_t(check), None)
        return found[0] if found else 0

    end = time.monotonic() + wait
    while time.monotonic() < end:
        hwnd = find()
        if hwnd:
            try:
                user32.keybd_event(0x12, 0, 0, 0)  # Alt вниз-вверх
                user32.keybd_event(0x12, 0, 2, 0)
                user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                return bool(user32.SetForegroundWindow(hwnd))
            except OSError:
                return False
        time.sleep(0.15)
    return False


def start(host: str, port: int, user: str, script_path: str, out_path: str, hint: str = "",
          body: str | None = None) -> subprocess.Popen:
    """Открывает окно с ssh: там человек вводит пароль от сервера. Вывод скрипта пишется в out_path.
    body — какой скрипт выполнить (по умолчанию — установка)."""
    ssh = ssh_path()
    if not ssh:
        raise VpsError("В Windows не включён клиент OpenSSH: Параметры → Приложения → Дополнительные компоненты → "
                       "«Клиент OpenSSH».")
    with open(script_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(script() if body is None else body)
    open(out_path, "w").close()
    opts = "-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ConnectTimeout=20"
    line = (f'"{ssh}" {opts} -p {port} {user}@{host} "bash -s" < "{script_path}" > "{out_path}"')
    if IS_WINDOWS:
        hint = re.sub(r'[&|<>^"%]', "", hint or "Enigma")  # текст для echo — без спецсимволов cmd
        # строка целиком, а не списком: иначе Python экранирует кавычки так, что cmd их не поймёт (/s — снять внешние)
        # 1.36.3: ssh не подключился (сервер недоступен, сменился ключ сервера…) — окно не закрывается сразу:
        # раньше оно мелькало и пропадало, и казалось, что «окно не открывается». Текст ошибки ssh виден в окне.
        fail = "echo. & echo Не удалось подключиться к серверу - причина написана выше. & pause"
        inner = f"chcp 65001 >nul & title {WINDOW_TITLE} & echo {hint} & echo. & {line} || ({fail})"
        proc = subprocess.Popen(f'cmd.exe /s /c "{inner}"', creationflags=subprocess.CREATE_NEW_CONSOLE)
        threading.Thread(target=bring_to_front, args=(WINDOW_TITLE,), daemon=True).start()
        return proc
    return subprocess.Popen(["/bin/sh", "-c", line])


def read_progress(out_path: str) -> tuple[str, str, str]:
    """(шаг, ошибка, результат) из того, что скрипт уже напечатал."""
    try:
        with open(out_path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return "", "", ""
    step = error = result = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("PULT_STEP:"):
            step = line[10:]
        elif line.startswith("PULT_ERROR:"):
            error = line[11:]
        elif line.startswith("PULT_RESULT:"):
            result = line[12:]
    return step, error, result


ALLOW_LOCAL_V6 = False  # только для проверок: принять и не публичный IPv6 (::1, fd…)


def ipv6_of(text: str) -> str:
    """IPv6-адрес из ответа сервера — только публичный (глобальные адреса 2000::/3), в том виде, как прислал сервер
    (строчными); иначе пусто. Правило одно с телефоном (Vps.ipv6Of)."""
    import ipaddress
    t = (text or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f:]{2,39}", t):
        return ""
    try:
        ip = ipaddress.IPv6Address(t)
    except ValueError:
        return ""
    if ip in ipaddress.IPv6Network("2000::/3") or (ALLOW_LOCAL_V6 and (ip.is_loopback or ip.is_private)):
        return t
    return ""


V6_MARK = " · IPv6"


def v6_links(links: list[str], host: str, ip6: str) -> list[str]:
    """Запасные ссылки «· IPv6»: те же ключи, вместо адреса IPv4 — IPv6 (основной вход, TCP и XHTTP)."""
    ip6 = ipv6_of(ip6)
    if not ip6 or ":" in host:
        return []
    out = []
    for link in links:
        head, sep, frag = link.partition("#")
        for port in (PORT_TCP, PORT_XHTTP):
            if f"@{host}:{port}?" in head:
                out.append(head.replace(f"@{host}:{port}?", f"@[{ip6}]:{port}?") + "#" + quote(unquote(frag) + V6_MARK))
                break
    return out


SHELL_MAX_OUT = 200_000


def shell_script(cmd: str, limit_s: int = 110) -> str:
    """1.39.3: «Командная строка сервера» — одна команда человека на его же сервере. Команда передаётся в base64
    (никаких кавычек и подстановок по дороге), без ввода с клавиатуры, с ограничением времени и размера вывода.
    Вывод — строкой PULT_OUT (base64), код возврата — в PULT_RESULT."""
    cmd = (cmd or "").replace("\r\n", "\n").strip()
    if not cmd:
        raise VpsError("пустая команда")
    if len(cmd) > 8000:
        raise VpsError("команда слишком длинная")
    b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
    return ("export LANG=C.UTF-8 LC_ALL=C.UTF-8 TERM=dumb\n"
            "cd ~ 2>/dev/null\n"
            "F=$(mktemp)\n"
            f"printf '%s' '{b64}' | base64 -d > \"$F\"\n"
            "set -o pipefail\n"
            f"OUT=$(timeout {int(limit_s)} bash \"$F\" 2>&1 </dev/null | head -c {SHELL_MAX_OUT}); RC=$?\n"
            "rm -f \"$F\"\n"
            "printf 'PULT_OUT:%s\\n' \"$(printf '%s' \"$OUT\" | base64 | tr -d '\\n')\"\n"
            "echo \"PULT_RESULT:rc=$RC\"\n")


def read_shell_out(out_path: str) -> str:
    """Вывод команды из строки PULT_OUT (без цветовых кодов терминала)."""
    try:
        with open(out_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("PULT_OUT:"):
                    raw = base64.b64decode(line[9:].strip() or "", validate=False)
                    text = raw.decode("utf-8", "replace")
                    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)[:SHELL_MAX_OUT]
    except (OSError, ValueError):
        pass
    return ""


def read_backup(out_path: str) -> str:
    """Строка PULT_BACKUP (копия настроек основного входа) из вывода скрипта или пусто."""
    try:
        with open(out_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("PULT_BACKUP:"):
                    return line[12:].strip()
    except OSError:
        pass
    return ""


def make_links(host: str, result: str, name: str, sni: str = SNI) -> list[str]:
    """Ссылки на свой сервер. Значения из ответа сервера проверяются по строгим шаблонам.
    1.38.3: пятое поле — IPv6 сервера; тогда добавляются запасные ссылки «· IPv6»."""
    parts = result.split("|")
    if len(parts) not in (4, 5):
        raise VpsError("сервер прислал непонятный ответ")
    uuid, pub, sid, path = parts[:4]
    ip6 = parts[4] if len(parts) == 5 else ""
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid) or not re.fullmatch(r"[A-Za-z0-9_\-]{40,50}", pub) \
            or not re.fullmatch(r"[0-9a-f]{2,16}", sid) or not re.fullmatch(r"[0-9a-f]{4,32}", path):
        raise VpsError("сервер прислал непонятный ответ")
    hp = f"[{host}]" if ":" in host else host
    common = f"security=reality&pbk={pub}&fp=chrome&sni={sni}&sid={sid}"
    main = [
        f"vless://{uuid}@{hp}:{PORT_TCP}?type=tcp&{common}&flow=xtls-rprx-vision#{quote(name)}",
        f"vless://{uuid}@{hp}:{PORT_XHTTP}?type=xhttp&path=%2F{path}&{common}#{quote(name + ' · XHTTP')}",
    ]
    return main + v6_links(main, host, ip6)


def wait(proc: subprocess.Popen, out_path: str, on_step, should_stop, timeout: float = 900.0) -> str:
    """Ждёт конца установки. Возвращает строку результата или бросает VpsError с понятной причиной."""
    started = time.time()
    last = ""
    while True:
        step, error, result = read_progress(out_path)
        if step and step != last:
            last = step
            on_step(STEPS.get(step, step))
        if result:
            return result
        if error:
            raise VpsError(ERRORS.get(error, error))
        if proc.poll() is not None:
            time.sleep(0.5)
            step, error, result = read_progress(out_path)
            if result:
                return result
            if error:
                raise VpsError(ERRORS.get(error, error))
            if not last:
                raise VpsError("не удалось войти на сервер — проверь адрес, порт, имя пользователя и пароль")
            raise VpsError("связь с сервером оборвалась во время установки — попробуй ещё раз")
        if should_stop():
            proc.terminate()
            raise VpsError("остановлено")
        if time.time() - started > timeout:
            proc.terminate()
            raise VpsError("установка идёт слишком долго — попробуй ещё раз")
        time.sleep(1.0)


# ---------- AmneziaWG 2.0 на своём сервере и устройства (роутер) — 1.24 ----------
# Ключи устройств создаёт программа: на сервер уходит только открытый ключ, закрытый с компьютера не уходит.
# Параметры маскировки (Jc, S1–S4, диапазоны H1–H4) тоже выбирает программа: у сервера и всех устройств
# они должны совпадать (I1 — нет, это только у устройства).

AWG_NET = "10.66.66"
AWG_ERRORS = {
    "awg_os": "AmneziaWG программа ставит только на Ubuntu (22.04 или новее)",
    "awg_install": "не удалось установить AmneziaWG — у сервера нет доступа к репозиторию Amnezia или закончилось место",
    "awg_repo": "сервер не смог подключить репозиторий Amnezia (launchpad.net) — проверь, что у сервера есть интернет, и попробуй снова",
    "awg_build": "модуль AmneziaWG не собрался для ядра сервера — обнови систему сервера (apt upgrade), перезагрузи его и попробуй снова",
    "awg_module": "модуль AmneziaWG не загрузился — обнови систему сервера, перезагрузи его и попробуй снова",
    "awg_service": "AmneziaWG на сервере не запустился",
    "noawg": "на сервере нет AmneziaWG, установленного программой — сначала нажми «AmneziaWG 2.0»",
    "awg_full": "на сервере уже 248 устройств — больше не поместится",
}
ERRORS.update(AWG_ERRORS)
STEPS.update({"awg": "Ставлю AmneziaWG на сервер", "peer": "Добавляю устройство на сервер"})
_RX_WGKEY = r"[A-Za-z0-9+/]{42,43}="


def awg_params(rnd=None) -> dict:
    """Набор маскировки AmneziaWG 2.0: свой у каждого сервера. Диапазоны H1–H4 не пересекаются и не задевают 1–4."""
    import secrets as _s
    rnd = rnd or _s.randbelow
    r = lambda lo, hi: lo + rnd(hi - lo + 1)  # noqa: E731
    jmin = r(20, 60)
    s1 = r(15, 150)
    s2 = r(15, 150)
    while s2 == s1 + 56:  # одинаковые размеры первых пакетов снова выдали бы WireGuard
        s2 = r(15, 150)
    hs, lo = [], r(100_000, 10_000_000)
    for _ in range(4):
        width = r(100_000, 50_000_000)
        hs.append(f"{lo}-{lo + width}")
        lo = lo + width + r(1_000, 100_000_000)
    order = [0, 1, 2, 3]
    for i in range(3, 0, -1):  # какой тип пакета в каком диапазоне — тоже случайно
        j = rnd(i + 1)
        order[i], order[j] = order[j], order[i]
    p = {"Jc": r(3, 8), "Jmin": jmin, "Jmax": jmin + r(20, 300), "S1": s1, "S2": s2, "S3": r(8, 55), "S4": r(4, 27)}
    for i, k in enumerate(("H1", "H2", "H3", "H4")):
        p[k] = hs[order[i]]
    # 1.39.1: AmneziaWG 3.1 — шифрование заголовков пакетов (ChaCha20). Ключ общий у сервера и всех устройств.
    # Сервер, который 3.1 не умеет, сам уберёт его и останется на 2.0 (см. AWG_SCRIPT).
    p["HeaderProtectionKey"] = base64.b64encode(bytes(r(0, 255) for _ in range(32))).decode()
    return p


def check_awg_params(p: dict) -> dict:
    """Параметры идут в скрипт для сервера — только числа и диапазоны чисел."""
    out = {}
    for k in ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"):
        v = int(p[k])
        if not 0 <= v <= 1280:
            raise VpsError("неверные параметры AmneziaWG")
        out[k] = v
    for k in ("H1", "H2", "H3", "H4"):
        m = re.fullmatch(r"([0-9]{1,10})-([0-9]{1,10})", str(p[k]))
        if not m or not 5 <= int(m.group(1)) <= int(m.group(2)) <= 4294967295:
            raise VpsError("неверные параметры AmneziaWG")
        out[k] = f"{int(m.group(1))}-{int(m.group(2))}"
    if p.get("HeaderProtectionKey"):
        if not re.fullmatch(_RX_WGKEY, str(p["HeaderProtectionKey"])):
            raise VpsError("неверные параметры AmneziaWG")
        out["HeaderProtectionKey"] = str(p["HeaderProtectionKey"])
    rng = sorted(tuple(int(x) for x in out[k].split("-")) for k in ("H1", "H2", "H3", "H4"))
    if any(rng[i][1] >= rng[i + 1][0] for i in range(3)) or out["Jmin"] > out["Jmax"]:
        raise VpsError("неверные параметры AmneziaWG")
    return out


def _awg_lines(p: dict) -> str:
    p = check_awg_params(p)
    return "\n".join(f"{k} = {p[k]}" for k in ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
                                              "HeaderProtectionKey") if k in p)


AWG_SCRIPT = r"""#!/bin/bash
# VEDOMYJ VPN: installs AmneziaWG 2.0 (kernel module from ppa:amnezia/ppa) next to Xray.
LOG=/var/log/vedomyj-awg.log
say()  { echo "PULT_STEP:$1"; echo "== $1" >> "$LOG"; }
fail() { tail -n 25 "$LOG" 2>/dev/null | sed 's/^/PULT_LOG:/'; echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || { echo "PULT_ERROR:root"; exit 1; }
: > "$LOG"
. /etc/os-release 2>/dev/null
[ "$ID" = "ubuntu" ] || fail awg_os
export DEBIAN_FRONTEND=noninteractive
APT="apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Retries=5"
# the Amnezia repository (Launchpad) sometimes answers 503 for a minute: retry the download, not a failed build
apt_try() {
  for i in 1 2 3; do
    $APT install "$@" >> "$LOG" 2>&1 && return 0
    tail -n 20 "$LOG" | grep -qE 'Failed to fetch|Unable to fetch|Temporary failure|Could not connect|50[0-9] ' || return 1
    sleep 20
  done
  return 1
}
say packages
$APT update >> "$LOG" 2>&1
$APT install software-properties-common gnupg iptables >> "$LOG" 2>&1 || fail awg_install
$APT install python3-launchpadlib >> "$LOG" 2>&1 || true
$APT install "linux-headers-$(uname -r)" >> "$LOG" 2>&1 || true
say awg
add-apt-repository -y ppa:amnezia/ppa >> "$LOG" 2>&1 || fail awg_repo
$APT update >> "$LOG" 2>&1
# a new Ubuntu with no Amnezia packages yet: use the packages built for 24.04 (noble)
if ! apt-cache policy amneziawg-tools 2>/dev/null | grep -q 'Candidate: [0-9]'; then
  echo "== no packages for $VERSION_CODENAME, using noble" >> "$LOG"
  for f in /etc/apt/sources.list.d/amnezia-ubuntu-ppa*; do
    [ -f "$f" ] && sed -i -E "s/^(Suites:[[:space:]]*)$VERSION_CODENAME\$/\1noble/; s#(ppa\.launchpadcontent\.net/amnezia/ppa/ubuntu/?[[:space:]]+)$VERSION_CODENAME([[:space:]])#\1noble\2#" "$f"
  done
  $APT update >> "$LOG" 2>&1
fi
apt_try amneziawg-tools || fail awg_install
command -v awg >/dev/null 2>&1 || fail awg_install
apt_try amneziawg || { tail -n 20 "$LOG" | grep -qE 'Failed to fetch|Unable to fetch|50[0-9] ' && fail awg_install; fail awg_build; }
modprobe amneziawg >> "$LOG" 2>&1 || fail awg_module
say keys
umask 077
mkdir -p /etc/amnezia/amneziawg
SPRIV=$(awg genkey)
SPUB=$(echo "$SPRIV" | awg pubkey)
[ -n "$SPUB" ] || fail keys
IFACE=$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')
[ -n "$IFACE" ] || IFACE=eth0
say config
systemctl stop awg-quick@awg0 >/dev/null 2>&1 || true
cat > /etc/amnezia/amneziawg/awg0.conf <<CONF
[Interface]
PrivateKey = $SPRIV
Address = __NET__.1/24
ListenPort = __PORT__
__PARAMS__
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -s __NET__.0/24 -o $IFACE -j MASQUERADE; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s __NET__.0/24 -o $IFACE -j MASQUERADE; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT

[Peer]
PublicKey = __CPUB__
AllowedIPs = __NET__.2/32
CONF
say tune
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow __PORT__/udp >/dev/null 2>&1
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=__PORT__/udp >/dev/null 2>&1; firewall-cmd --reload >/dev/null 2>&1 || true
fi
say start
systemctl enable awg-quick@awg0 >/dev/null 2>&1 || true
systemctl restart awg-quick@awg0 >/dev/null 2>&1
sleep 2
# AmneziaWG 3.1 (header protection) needs tools and module 3.1; an older server falls back to 2.0 by itself
GEN=2
if grep -q '^HeaderProtectionKey' /etc/amnezia/amneziawg/awg0.conf; then
  if awg show awg0 >/dev/null 2>&1 && awg showconf awg0 2>/dev/null | grep -q '^HeaderProtectionKey'; then
    GEN=3
  else
    echo "== AmneziaWG 3.1 is not supported here, falling back to 2.0" >> "$LOG"
    sed -i '/^HeaderProtectionKey/d' /etc/amnezia/amneziawg/awg0.conf
    systemctl restart awg-quick@awg0 >/dev/null 2>&1
    sleep 2
  fi
fi
awg show awg0 >/dev/null 2>&1 || fail awg_service
echo "PULT_RESULT:$SPUB|__PORT__|2|$GEN"
"""

# ещё одно устройство (роутер, телевизор, второй телефон): свой ключ и свой адрес в сети AmneziaWG
AWG_PEER_SCRIPT = r"""#!/bin/bash
fail() { echo "PULT_ERROR:$1"; exit 1; }
echo "PULT_STEP:peer"
[ "$(id -u)" = "0" ] || fail root
CONF=/etc/amnezia/amneziawg/awg0.conf
[ -f "$CONF" ] && command -v awg >/dev/null 2>&1 || fail noawg
N=""
for i in $(seq 3 250); do
  grep -q "__NET__.$i/32" "$CONF" || { N=$i; break; }
done
[ -n "$N" ] || fail awg_full
printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = __NET__.%s/32\n' "__CPUB__" "$N" >> "$CONF"
awg set awg0 peer "__CPUB__" allowed-ips "__NET__.$N/32" >/dev/null 2>&1 || fail awg_service
SPUB=$(awg show awg0 public-key)
PORT=$(awg show awg0 listen-port)
echo "PULT_RESULT:$SPUB|$PORT|$N"
"""


def awg_script(client_pub: str, port: int, params: dict) -> str:
    if not re.fullmatch(_RX_WGKEY, client_pub or "") or not 1024 <= int(port) <= 65535:
        raise VpsError("неверный ключ или порт AmneziaWG")
    return (AWG_SCRIPT.replace("__PARAMS__", _awg_lines(params)).replace("__CPUB__", client_pub)
            .replace("__PORT__", str(int(port))).replace("__NET__", AWG_NET))


def awg_peer_script(client_pub: str) -> str:
    if not re.fullmatch(_RX_WGKEY, client_pub or ""):
        raise VpsError("неверный ключ AmneziaWG")
    return AWG_PEER_SCRIPT.replace("__CPUB__", client_pub).replace("__NET__", AWG_NET)


def parse_awg_result(result: str) -> tuple[str, int, int]:
    """«ключ сервера|порт[|номер устройства]» → (ключ, порт, номер). Всё проверяется по шаблонам."""
    parts = result.split("|")
    if len(parts) not in (2, 3, 4) or not re.fullmatch(_RX_WGKEY, parts[0]) or not re.fullmatch(r"[0-9]{4,5}", parts[1]) \
            or (len(parts) >= 3 and not re.fullmatch(r"[0-9]{1,3}", parts[2])) or (len(parts) == 4 and parts[3] not in ("2", "3")):
        raise VpsError("сервер прислал непонятный ответ")
    n = int(parts[2]) if len(parts) >= 3 else 2
    if not 1024 <= int(parts[1]) <= 65535 or not 2 <= n <= 250:
        raise VpsError("сервер прислал непонятный ответ")
    return parts[0], int(parts[1]), n


def awg_result_gen(result: str) -> int:
    """1.39.1: какой AmneziaWG встал на сервер — 3 (3.1, шифрование заголовков) или 2."""
    parts = (result or "").split("|")
    return 3 if len(parts) == 4 and parts[3] == "3" else 2


def awg_client_conf(host: str, port: int, server_pub: str, client_priv: str, n: int, params: dict,
                    i1: str = "", dns: str = "1.1.1.1, 1.0.0.1") -> str:
    """Конфиг AmneziaWG для устройства (компьютер, телефон, роутер)."""
    hp = f"[{host}]" if ":" in host else host
    lines = ["[Interface]", f"PrivateKey = {client_priv}", f"Address = {AWG_NET}.{int(n)}/32", f"DNS = {dns}",
             _awg_lines(params)]
    if i1:
        lines.append(f"I1 = {i1}")
    lines += ["", "[Peer]", f"PublicKey = {server_pub}", f"Endpoint = {hp}:{int(port)}", "AllowedIPs = 0.0.0.0/0, ::/0",
              "PersistentKeepalive = 25"]
    return "\n".join(lines) + "\n"


# ---------- DNS-туннель через свой домен (Xray XDNS) — эксперимент 1.25 ----------
# Последний запасной путь, когда наружу открыт только DNS: mKCP внутри DNS-запросов к своему домену,
# через обычные DNS-серверы (по умолчанию Яндекс). На сервере — отдельная маленькая служба Xray на UDP 5300,
# внешний UDP 53 перенаправляется на неё (только на основном сетевом интерфейсе). Основной Xray не трогается.
# Внутри — шифрование AES-128-GCM с паролем: DNS-серверы по пути видят только случайные байты.

XDNS_PORT = 5300
XDNS_SERVER_MTU = 900      # ответ TXT при EDNS 1232 — совет документации Xray
XDNS_RESOLVERS = ("77.88.8.8:53", "77.88.8.1:53")   # Яндекс DNS: обычно открыт и при белых списках
XDNS_NAME = "DNS-туннель"
XDNS_ERRORS = {
    "xdns_xray": "на сервере старое ядро Xray, а обновить его не вышло — у сервера нет доступа к GitHub",
    "xdns_dns53": "на сервере уже работает свой DNS-сервер на порту 53 — DNS-туннель с ним не уживётся",
    "xdns_port": f"порт {XDNS_PORT} на сервере занят другой программой",
    "xdns_config": "Xray не принял настройки DNS-туннеля",
    "xdns_service": "DNS-туннель на сервере не запустился",
    "xdns_fw": "на сервере нет iptables, и его не удалось установить",
    "xdns_keys": "Xray на сервере не создал ключ шифрования туннеля",
}
ERRORS.update(XDNS_ERRORS)
STEPS.update({"xdns": "Ставлю DNS-туннель на сервер"})
_RX_DOMAIN = re.compile(r"(?=.{4,60}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
_RX_SECRET = re.compile(r"[A-Za-z0-9_-]{16,64}")
_RX_IFACE = re.compile(r"[A-Za-z0-9_.@-]{1,15}")
_RX_VLESSENC = re.compile(r"mlkem768x25519plus\.[A-Za-z0-9_.-]{20,300}")  # VLESS Encryption (открытая часть)


def check_domain(domain: str) -> str:
    """Домен туннеля (например t.example.ru): строчные буквы, цифры, дефис, точки; 4–60 знаков; хотя бы 3 части —
    туннелю нужен отдельный поддомен, весь домен целиком отдавать нельзя."""
    d = (domain or "").strip().lower().rstrip(".")
    try:
        d = d.encode("idna").decode("ascii") if any(ord(c) > 127 for c in d) else d
    except UnicodeError:
        raise VpsError("в имени домена недопустимые знаки")
    if not _RX_DOMAIN.fullmatch(d) or d.count(".") < 2:
        raise VpsError("нужен поддомен своего домена, например t.example.ru")
    return d


def xdns_password(rnd=None) -> str:
    import secrets
    return (rnd or secrets.SystemRandom()).choice("abcdefghjkmnpqrstuvwxyz") + secrets.token_urlsafe(18)


def xdns_server_config(domain: str, uuid: str, password: str, decryption: str = "__DEC__", port: int = XDNS_PORT,
                       listen: str = "0.0.0.0") -> dict:
    """Настройки отдельной службы Xray DNS-туннеля. VLESS Encryption обязателен: ядра с 26.7.11 не пускают VLESS
    без TLS к публичным адресам. Ключ создаёт сам сервер (xray vlessenc) — в скрипте здесь метка __DEC__."""
    from . import links
    mask = links.xdns_mask(domain, password)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "xdns", "listen": listen, "port": port, "protocol": "vless",
                      "settings": {"clients": [{"id": uuid}], "decryption": decryption},
                      "streamSettings": {"network": "kcp", "kcpSettings": {
                          "mtu": XDNS_SERVER_MTU, "tti": 200, "uplinkCapacity": 4, "downlinkCapacity": 1,
                          "congestion": True, "readBufferSize": 2, "writeBufferSize": 2}, "finalmask": mask}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]},
    }


XDNS_SCRIPT = r"""#!/bin/bash
# VEDOMYJ VPN: DNS tunnel (Xray XDNS) as a separate small Xray service; the main Xray is not touched.
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
X=/usr/local/bin/xray
NEED=__XDNS_MIN__
newer() { [ -n "$1" ] && [ "$(printf '%s\n%s\n' "$NEED" "$1" | sort -V | head -n1)" = "$NEED" ]; }
say xdns
export DEBIAN_FRONTEND=noninteractive
HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
if ! newer "$HAVE"; then
  command -v curl >/dev/null 2>&1 || fail xdns_xray
  XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh
  bash -c "$(curl -fsSL --retry 3 $XI)" @ install >/tmp/pult-xray-install.log 2>&1 \
    || bash -c "$(curl -fsSL --retry 3 $XI)" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1 || fail xdns_xray
  HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
  newer "$HAVE" || fail xdns_xray
fi
if ! command -v iptables >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq iptables >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q iptables >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q iptables >/dev/null 2>&1; fi
  command -v iptables >/dev/null 2>&1 || fail xdns_fw
fi
systemctl stop vedomyj-xdns >/dev/null 2>&1 || true
# someone else's DNS server on a public address: redirecting port 53 would break it
ss -Hlun 2>/dev/null | awk '{print $4}' | grep -E ':53$' | grep -vE '^(127\.|\[::1\]|\[?::ffff:127\.)' | grep -q . && fail xdns_dns53
ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE ':__PORT__$' && fail xdns_port
G=nogroup; getent group nogroup >/dev/null 2>&1 || G=nobody
# VLESS Encryption key (X25519 authentication, the short one): the private part stays here
VE=$($X vlessenc 2>/dev/null)
ENCS=$(printf '%s\n' "$VE" | grep -o '"encryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
DECS=$(printf '%s\n' "$VE" | grep -o '"decryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
ENC=""; DEC=""; i=0
for e in $ENCS; do
  i=$((i+1))
  if [ ${#e} -lt 300 ]; then ENC=$e; DEC=$(printf '%s\n' "$DECS" | sed -n "${i}p"); break; fi
done
RX='^mlkem768x25519plus\.[A-Za-z0-9_.-]{20,300}$'
printf '%s' "$ENC" | grep -qE "$RX" || fail xdns_keys
printf '%s' "$DEC" | grep -qE "$RX" || fail xdns_keys
mkdir -p /usr/local/etc/xray-xdns
cat > /usr/local/etc/xray-xdns/config.json <<'JSON'
__CONFIG__
JSON
sed -i "s|__DEC__|$DEC|" /usr/local/etc/xray-xdns/config.json
chown root:$G /usr/local/etc/xray-xdns/config.json; chmod 640 /usr/local/etc/xray-xdns/config.json
XRAY_LOCATION_ASSET=/usr/local/share/xray $X run -test -c /usr/local/etc/xray-xdns/config.json >/tmp/pult-xdns-test.log 2>&1 || fail xdns_config
cat > /usr/local/sbin/vedomyj-xdns-nat <<'NAT'
#!/bin/sh
# VEDOMYJ VPN: external UDP 53 -> __PORT__ (DNS tunnel), only on the interface with the default route.
IF=__IFACE__
[ -n "$IF" ] || IF=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$IF" ] || exit 0
R="-i $IF -p udp --dport 53 -j REDIRECT --to-ports __PORT__"
case "$1" in
  add) iptables -t nat -C PREROUTING $R 2>/dev/null || iptables -t nat -I PREROUTING $R
       if command -v ip6tables >/dev/null 2>&1; then ip6tables -t nat -C PREROUTING $R 2>/dev/null || ip6tables -t nat -I PREROUTING $R 2>/dev/null; fi ;;
  del) while iptables -t nat -D PREROUTING $R 2>/dev/null; do :; done
       if command -v ip6tables >/dev/null 2>&1; then while ip6tables -t nat -D PREROUTING $R 2>/dev/null; do :; done; fi ;;
esac
exit 0
NAT
chmod 755 /usr/local/sbin/vedomyj-xdns-nat
cat > /etc/systemd/system/vedomyj-xdns.service <<UNIT
[Unit]
Description=VEDOMYJ VPN DNS tunnel (Xray XDNS)
After=network-online.target
Wants=network-online.target

[Service]
User=nobody
Group=$G
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStartPre=+/usr/local/sbin/vedomyj-xdns-nat add
ExecStart=$X run -c /usr/local/etc/xray-xdns/config.json
ExecStopPost=+/usr/local/sbin/vedomyj-xdns-nat del
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow 53/udp >/dev/null 2>&1; ufw allow __PORT__/udp >/dev/null 2>&1
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=53/udp >/dev/null 2>&1; firewall-cmd --permanent --add-port=__PORT__/udp >/dev/null 2>&1
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
systemctl daemon-reload
systemctl enable vedomyj-xdns >/dev/null 2>&1 || true
systemctl restart vedomyj-xdns >/dev/null 2>&1
sleep 2
systemctl is-active --quiet vedomyj-xdns || fail xdns_service
echo "PULT_RESULT:__PORT__|$HAVE|$ENC"
"""


def xdns_script(domain: str, uuid: str, password: str, iface: str = "") -> str:
    """Скрипт DNS-туннеля. Значения проверяются строго — они попадают в скрипт оболочки и настройки Xray.
    iface — только для проверки на GitHub (сетевое пространство); на сервере берётся интерфейс маршрута по умолчанию."""
    import json
    from . import links
    domain = check_domain(domain)
    if not re.fullmatch(_RX_UUID, uuid or "") or not _RX_SECRET.fullmatch(password or "") \
            or (iface and not _RX_IFACE.fullmatch(iface)):
        raise VpsError("неверные параметры DNS-туннеля")
    cfg = json.dumps(xdns_server_config(domain, uuid, password), separators=(",", ":"), ensure_ascii=True)
    need = ".".join(str(x) for x in links.XDNS_MIN)
    return (XDNS_SCRIPT.replace("__CONFIG__", cfg).replace("__PORT__", str(XDNS_PORT))
            .replace("__XDNS_MIN__", need).replace("__IFACE__", iface))


def parse_xdns_result(result: str) -> tuple[int, str, str]:
    """Ответ скрипта: «порт|версия Xray|открытая часть ключа VLESS Encryption»."""
    m = re.fullmatch(r"(\d{2,5})\|([0-9][0-9.]{2,20})\|(" + _RX_VLESSENC.pattern + ")", (result or "").strip())
    if not m:
        raise VpsError("сервер прислал непонятный ответ")
    return int(m.group(1)), m.group(2), m.group(3)


def make_xdns_link(domain: str, uuid: str, password: str, enc: str, name: str, resolvers=XDNS_RESOLVERS,
                   address: str = "") -> str:
    """Ссылка на DNS-туннель: адрес — первый DNS-сервер (сам сервер при белых списках недоступен), запросы идут
    через все DNS-серверы из маскировки fm; там же домен и пароль. address — только для проверки на GitHub."""
    import json
    from . import links
    domain = check_domain(domain)
    if not re.fullmatch(_RX_UUID, uuid or "") or not _RX_SECRET.fullmatch(password or "") or not resolvers \
            or not _RX_VLESSENC.fullmatch(enc or ""):
        raise VpsError("неверные параметры DNS-туннеля")
    host, _, port = resolvers[0].rpartition(":")
    host = address or host
    fm = json.dumps(links.xdns_mask(domain, password, list(resolvers)), separators=(",", ":"), ensure_ascii=True)
    hp = f"[{host}]" if ":" in host else host
    return (f"vless://{uuid}@{hp}:{int(port)}?encryption={enc}&type=kcp&security=none&fm={quote(fm, safe='')}"
            f"#{quote(name)}")


# ---------- 1.37: ICMP-туннель (Xray xicmp): VLESS + mKCP внутри эхо-запросов ICMP («пингов») ----------
# Отдельная служба Xray; основной Xray и другие службы не трогаются. Порт UDP служба слушает только на 127.0.0.1 —
# снаружи туннель виден лишь как ping. Пока служба работает, ядро Linux само на ping не отвечает (иначе оно
# возвращало бы каждый пакет туннеля обратно) — сервер для чужих выглядит «не пингуется».

ICMP_PORT = 5301
ICMP_NAME = "ICMP-туннель"
ICMP_ERRORS = {
    "icmp_xray": "на сервере старое ядро Xray, а обновить его не вышло — у сервера нет доступа к GitHub",
    "icmp_port": f"порт {ICMP_PORT} на сервере занят другой программой",
    "icmp_config": "Xray не принял настройки ICMP-туннеля",
    "icmp_service": "ICMP-туннель на сервере не запустился",
    "icmp_keys": "Xray на сервере не создал ключ шифрования туннеля",
}
ERRORS.update(ICMP_ERRORS)
STEPS.update({"icmp": "Ставлю ICMP-туннель на сервер"})
ICMP_MIN = (26, 3, 27)   # xicmp в Finalmask — с этой версии ядра


def icmp_server_config(uuid: str, password: str, decryption: str = "__DEC__", port: int = ICMP_PORT) -> dict:
    """Настройки службы ICMP-туннеля. VLESS Encryption обязателен (ядро не пускает VLESS без TLS к публичным
    адресам); ключ создаёт сам сервер (метка __DEC__)."""
    from . import links
    kcp = dict(links.XICMP_KCP, uplinkCapacity=100, downlinkCapacity=20)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "xicmp", "listen": "127.0.0.1", "port": port, "protocol": "vless",
                      "settings": {"clients": [{"id": uuid}], "decryption": decryption},
                      "streamSettings": {"network": "kcp", "kcpSettings": kcp, "finalmask": links.xicmp_mask(password)}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]},
    }


ICMP_SCRIPT = r"""#!/bin/bash
# VEDOMYJ VPN: ICMP tunnel (Xray xicmp) as a separate small Xray service; the main Xray is not touched.
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
X=/usr/local/bin/xray
NEED=__MIN__
newer() { [ -n "$1" ] && [ "$(printf '%s\n%s\n' "$NEED" "$1" | sort -V | head -n1)" = "$NEED" ]; }
say icmp
export DEBIAN_FRONTEND=noninteractive
HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
if ! newer "$HAVE"; then
  command -v curl >/dev/null 2>&1 || fail icmp_xray
  XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh
  bash -c "$(curl -fsSL --retry 3 $XI)" @ install >/tmp/pult-xray-install.log 2>&1 \
    || bash -c "$(curl -fsSL --retry 3 $XI)" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1 || fail icmp_xray
  HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
  newer "$HAVE" || fail icmp_xray
fi
systemctl stop vedomyj-icmp >/dev/null 2>&1 || true
ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE ':__PORT__$' && fail icmp_port
G=nogroup; getent group nogroup >/dev/null 2>&1 || G=nobody
VE=$($X vlessenc 2>/dev/null)
ENCS=$(printf '%s\n' "$VE" | grep -o '"encryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
DECS=$(printf '%s\n' "$VE" | grep -o '"decryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
ENC=""; DEC=""; i=0
for e in $ENCS; do
  i=$((i+1))
  if [ ${#e} -lt 300 ]; then ENC=$e; DEC=$(printf '%s\n' "$DECS" | sed -n "${i}p"); break; fi
done
RX='^mlkem768x25519plus\.[A-Za-z0-9_.-]{20,300}$'
printf '%s' "$ENC" | grep -qE "$RX" || fail icmp_keys
printf '%s' "$DEC" | grep -qE "$RX" || fail icmp_keys
mkdir -p /usr/local/etc/xray-icmp
cat > /usr/local/etc/xray-icmp/config.json <<'JSON'
__CONFIG__
JSON
sed -i "s|__DEC__|$DEC|" /usr/local/etc/xray-icmp/config.json
chown root:$G /usr/local/etc/xray-icmp/config.json; chmod 640 /usr/local/etc/xray-icmp/config.json
XRAY_LOCATION_ASSET=/usr/local/share/xray $X run -test -c /usr/local/etc/xray-icmp/config.json >/tmp/pult-icmp-test.log 2>&1 || fail icmp_config
cat > /usr/local/sbin/vedomyj-icmp-ping <<'PING'
#!/bin/sh
# VEDOMYJ VPN: while the ICMP tunnel works, the Linux kernel does not answer ping itself (it would echo every
# tunnel packet back); the previous values are restored when the tunnel stops.
S=/usr/local/etc/xray-icmp/ping.saved
case "$1" in
  off) [ -f $S ] || { printf '%s %s\n' "$(sysctl -n net.ipv4.icmp_echo_ignore_all 2>/dev/null || echo 0)" \
                       "$(sysctl -n net.ipv6.icmp.echo_ignore_all 2>/dev/null || echo 0)" > $S; }
       sysctl -qw net.ipv4.icmp_echo_ignore_all=1 2>/dev/null; sysctl -qw net.ipv6.icmp.echo_ignore_all=1 2>/dev/null ;;
  on)  if [ -f $S ]; then read a b < $S; rm -f $S; else a=0; b=0; fi
       sysctl -qw net.ipv4.icmp_echo_ignore_all=${a:-0} 2>/dev/null; sysctl -qw net.ipv6.icmp.echo_ignore_all=${b:-0} 2>/dev/null ;;
esac
exit 0
PING
chmod 755 /usr/local/sbin/vedomyj-icmp-ping
cat > /etc/systemd/system/vedomyj-icmp.service <<UNIT
[Unit]
Description=VEDOMYJ VPN ICMP tunnel (Xray xicmp)
After=network-online.target
Wants=network-online.target

[Service]
User=nobody
Group=$G
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
ExecStartPre=+/usr/local/sbin/vedomyj-icmp-ping off
ExecStart=$X run -c /usr/local/etc/xray-icmp/config.json
ExecStopPost=+/usr/local/sbin/vedomyj-icmp-ping on
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable vedomyj-icmp >/dev/null 2>&1 || true
systemctl restart vedomyj-icmp >/dev/null 2>&1
sleep 2
systemctl is-active --quiet vedomyj-icmp || fail icmp_service
echo "PULT_RESULT:__PORT__|$HAVE|$ENC"
"""


def icmp_script(uuid: str, password: str) -> str:
    """Скрипт ICMP-туннеля. Значения проверяются строго — они попадают в скрипт и настройки Xray."""
    import json
    if not re.fullmatch(_RX_UUID, uuid or "") or not _RX_SECRET.fullmatch(password or ""):
        raise VpsError("неверные параметры ICMP-туннеля")
    cfg = json.dumps(icmp_server_config(uuid, password), separators=(",", ":"), ensure_ascii=True)
    return (ICMP_SCRIPT.replace("__CONFIG__", cfg).replace("__PORT__", str(ICMP_PORT))
            .replace("__MIN__", ".".join(str(x) for x in ICMP_MIN)))


def parse_icmp_result(result: str) -> tuple[int, str, str]:
    """Ответ скрипта: «порт|версия Xray|открытая часть ключа VLESS Encryption»."""
    return parse_xdns_result(result)


def make_icmp_link(host: str, uuid: str, password: str, enc: str, name: str) -> str:
    """Ссылка на ICMP-туннель: адрес сервера (порт в ICMP не нужен — ставится условный), маскировка в fm."""
    import json
    from . import links
    if not re.fullmatch(_RX_UUID, uuid or "") or not _RX_SECRET.fullmatch(password or "") \
            or not _RX_VLESSENC.fullmatch(enc or "") or not host or any(c in host for c in "/?#@ "):
        raise VpsError("неверные параметры ICMP-туннеля")
    fm = json.dumps(links.xicmp_mask(password), separators=(",", ":"), ensure_ascii=True)
    hp = f"[{host}]" if ":" in host else host
    return (f"vless://{uuid}@{hp}:{ICMP_PORT}?encryption={enc}&type=kcp&security=none&fm={quote(fm, safe='')}"
            f"#{quote(name)}")


# ---------- Свой протокол VEDOMYJ: шифрование VLESS + свой диалект (pult/dialect.py) ----------
# Отдельная служба Xray; основной Xray не трогается. 1.28 (VEDOMYJ 2) — три входа на одном ключе шифрования:
# TCP (первый свободный обычный порт HTTP), HTTP «нарезка» (второй), UDP под видом видеозвонка (порт STUN/TURN)
# + блок из 1000 портов для прыжков (iptables перенаправляет их на порт UDP).

PROTO_ERRORS = {
    "proto_xray": "на сервере старое ядро Xray, а обновить его не вышло — у сервера нет доступа к GitHub",
    "proto_port": "на сервере заняты обычные порты HTTP (80, 8080, 8880, 2052, 2082, 2086, 2095) — нужно два свободных",
    "proto_uport": "на сервере заняты порты UDP для видеозвонков (3478–3481, 5349, 19302–19304) — нужно два свободных",
    "proto_hport": "на сервере заняты порты HTTPS (8443, 2053, 2083, 2087, 2096, 9443) — нужен один свободный",
    "proto_cert": "на сервере не получилось сделать сертификат для HTTPS и QUIC (нет openssl)",
    "proto_keys": "Xray на сервере не создал ключ шифрования протокола",
    "proto_config": "Xray не принял настройки своего протокола",
    "proto_service": "свой протокол на сервере не запустился",
}
ERRORS.update(PROTO_ERRORS)
STEPS.update({"proto": "Ставлю свой протокол на сервер"})


PROTO_DIR = "/usr/local/etc/xray-proto"
PROTO_CERT = {"certificateFile": PROTO_DIR + "/cert.pem", "keyFile": PROTO_DIR + "/key.pem"}


def proto_server_config(dial: dict, uuid: str, password: str, decryption: str = "__DEC__", ports=None,
                        listen: str = "0.0.0.0") -> dict:
    """Настройки службы своего протокола. В скрипте порты и ключ — метки "__PORT__", "__PORT2__", "__UPORT__",
    "__PORT3__" (HTTPS), "__UPORT2__" (QUIC) и __DEC__ (выбирает сервер). ports — (TCP, HTTP, UDP, HTTPS, QUIC)
    для проверок. Сертификат HTTPS и QUIC — самоподписанный, его делает скрипт (PROTO_CERT)."""
    from . import dialect
    p1, p2, pu, p3, pq = ports if ports else ("__PORT__", "__PORT2__", "__UPORT__", "__PORT3__", "__UPORT2__")
    client = {"clients": [{"id": uuid}], "decryption": decryption}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "vproto", "listen": listen, "port": p1, "protocol": "vless", "settings": client,
             "streamSettings": {"network": "raw", "finalmask": dialect.mask(dial, password)}},
            {"tag": "vproto-http", "listen": listen, "port": p2, "protocol": "vless", "settings": client,
             "streamSettings": {"network": "xhttp", "xhttpSettings": dialect.xhttp_server(dial)}},
            {"tag": "vproto-udp", "listen": listen, "port": pu, "protocol": "vless", "settings": client,
             "streamSettings": {"network": "kcp", "kcpSettings": dict(dialect.KCP_SERVER),
                                "finalmask": dialect.udp_mask(dial, password)}},
            {"tag": "vproto-https", "listen": listen, "port": p3, "protocol": "vless",
             "settings": {"clients": [{"id": uuid}], "decryption": "none"},
             "streamSettings": {"network": "xhttp", "xhttpSettings": dialect.xhttp_server(dial), "security": "tls",
                                "tlsSettings": {"alpn": ["h2", "http/1.1"], "certificates": [dict(PROTO_CERT)]}}},
            {"tag": "vproto-quic", "listen": listen, "port": pq, "protocol": "hysteria",
             "settings": {"version": 2, "clients": [{"auth": password}]},
             "streamSettings": {"network": "hysteria", "hysteriaSettings": {"version": 2}, "security": "tls",
                                "tlsSettings": {"alpn": ["h3"], "certificates": [dict(PROTO_CERT)]},
                                "finalmask": dialect.quic_mask(dial, password)}},
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]},
    }


PROTO_SCRIPT = r"""#!/bin/bash
# VEDOMYJ VPN: own protocol (VLESS Encryption + per-server dialect) as a separate small Xray service.
# Entrances: TCP, HTTP (XHTTP, many short requests), UDP (mKCP like a video call) + port hopping,
# HTTPS (XHTTP as one stream over TLS, self-signed certificate pinned by clients), QUIC (Hysteria2 like a video call).
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
X=/usr/local/bin/xray
NEED=__MIN__
newer() { [ -n "$1" ] && [ "$(printf '%s\n%s\n' "$NEED" "$1" | sort -V | head -n1)" = "$NEED" ]; }
say proto
export DEBIAN_FRONTEND=noninteractive
HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
if ! newer "$HAVE"; then
  command -v curl >/dev/null 2>&1 || fail proto_xray
  XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh
  bash -c "$(curl -fsSL --retry 3 $XI)" @ install >/tmp/pult-xray-install.log 2>&1 \
    || bash -c "$(curl -fsSL --retry 3 $XI)" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1 || fail proto_xray
  HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
  newer "$HAVE" || fail proto_xray
fi
systemctl stop vedomyj-proto >/dev/null 2>&1 || true
tcp_busy() { ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE ":$1\$"; }
udp_busy() { ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE ":$1\$"; }
P1=""; P2=""
for p in __PORTS__; do
  tcp_busy $p && continue
  if [ -z "$P1" ]; then P1=$p; elif [ -z "$P2" ]; then P2=$p; break; fi
done
[ -n "$P2" ] || fail proto_port
U=""
for p in __UPORTS__; do udp_busy $p || { U=$p; break; }; done
[ -n "$U" ] || fail proto_uport
P3=""
for p in __HPORTS__; do tcp_busy $p || { P3=$p; break; }; done
[ -n "$P3" ] || fail proto_hport
U2=""
for p in __UPORTS__; do [ "$p" = "$U" ] && continue; udp_busy $p || { U2=$p; break; }; done
[ -n "$U2" ] || fail proto_uport
# port hopping: a block of __HOPSIZE__ UDP ports redirected to $U; a block with someone's UDP service is skipped
if ! command -v iptables >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq iptables >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q iptables >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q iptables >/dev/null 2>&1; fi
fi
HOP=0
if command -v iptables >/dev/null 2>&1; then
  USED=$(ss -Hlun 2>/dev/null | awk '{print $4}' | sed 's/.*://')
  h=__HOP__; n=0
  while [ $n -lt __HOPBLOCKS__ ]; do
    e=$((h + __HOPSIZE__ - 1)); clash=0
    for q in $USED; do case "$q" in ''|*[!0-9]*) ;; *) [ "$q" -ge "$h" ] && [ "$q" -le "$e" ] && clash=1 ;; esac; done
    [ $clash = 0 ] && { HOP=$h; break; }
    h=$((h + __HOPSIZE__)); [ $h -ge $((__HOPFIRST__ + __HOPBLOCKS__ * __HOPSIZE__)) ] && h=__HOPFIRST__
    n=$((n+1))
  done
fi
G=nogroup; getent group nogroup >/dev/null 2>&1 || G=nobody
# VLESS Encryption key (X25519 authentication, the short one): the private part stays here
VE=$($X vlessenc 2>/dev/null)
ENCS=$(printf '%s\n' "$VE" | grep -o '"encryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
DECS=$(printf '%s\n' "$VE" | grep -o '"decryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
ENC=""; DEC=""; i=0
for e in $ENCS; do
  i=$((i+1))
  if [ ${#e} -lt 300 ]; then ENC=$e; DEC=$(printf '%s\n' "$DECS" | sed -n "${i}p"); break; fi
done
RX='^mlkem768x25519plus\.[A-Za-z0-9_.-]{20,300}$'
printf '%s' "$ENC" | grep -qE "$RX" || fail proto_keys
printf '%s' "$DEC" | grep -qE "$RX" || fail proto_keys
# fully random look + own padding of lengths and pauses (if the key has the expected shape; otherwise as is)
RND='s/^mlkem768x25519plus\.native\.([a-z0-9]+)\.([A-Za-z0-9_-]+)$/mlkem768x25519plus.random.\1.__PAD__.\2/'
OK2='^mlkem768x25519plus\.random\.[a-z0-9]+\.__PADRX__\.[A-Za-z0-9_-]{20,}$'
E2=$(printf '%s' "$ENC" | sed -E "$RND"); D2=$(printf '%s' "$DEC" | sed -E "$RND")
if printf '%s' "$E2" | grep -qE "$OK2" && printf '%s' "$D2" | grep -qE "$OK2"; then ENC=$E2; DEC=$D2; fi
mkdir -p /usr/local/etc/xray-proto
# self-signed certificate for HTTPS and QUIC: the name is the dialect's own invented site; clients pin its SHA-256
if ! command -v openssl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq openssl >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q openssl >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q openssl >/dev/null 2>&1; fi
fi
command -v openssl >/dev/null 2>&1 || fail proto_cert
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=__HOST__" \
  -addext "subjectAltName=DNS:__HOST__" -keyout /usr/local/etc/xray-proto/key.pem \
  -out /usr/local/etc/xray-proto/cert.pem >/dev/null 2>&1 || fail proto_cert
PIN=$(openssl x509 -in /usr/local/etc/xray-proto/cert.pem -outform der 2>/dev/null | sha256sum | cut -d' ' -f1)
printf '%s' "$PIN" | grep -qE '^[0-9a-f]{64}$' || fail proto_cert
chown root:$G /usr/local/etc/xray-proto/key.pem /usr/local/etc/xray-proto/cert.pem
chmod 640 /usr/local/etc/xray-proto/key.pem; chmod 644 /usr/local/etc/xray-proto/cert.pem
# bigger socket buffers: QUIC and fast TCP on long lines need them (the kernel default is small)
printf 'net.core.rmem_max=16777216\nnet.core.wmem_max=16777216\n' > /etc/sysctl.d/99-vedomyj-proto.conf
sysctl -q -p /etc/sysctl.d/99-vedomyj-proto.conf >/dev/null 2>&1 || true
cat > /usr/local/etc/xray-proto/config.json <<'JSON'
__CONFIG__
JSON
sed -i "s|__DEC__|$DEC|g; s|\"__PORT__\"|$P1|; s|\"__PORT2__\"|$P2|; s|\"__UPORT__\"|$U|; s|\"__PORT3__\"|$P3|; s|\"__UPORT2__\"|$U2|" /usr/local/etc/xray-proto/config.json
chown root:$G /usr/local/etc/xray-proto/config.json; chmod 640 /usr/local/etc/xray-proto/config.json
XRAY_LOCATION_ASSET=/usr/local/share/xray $X run -test -c /usr/local/etc/xray-proto/config.json >/tmp/pult-proto-test.log 2>&1 || fail proto_config
NATPRE=""; NATPOST=""
if [ "$HOP" != 0 ]; then
  cat > /usr/local/sbin/vedomyj-proto-nat <<'NAT'
#!/bin/sh
# VEDOMYJ VPN: UDP @HOP@-@HOPEND@ -> @U@ (port hopping of the own protocol), only on the interface with the default route.
IF=__IFACE__
[ -n "$IF" ] || IF=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
[ -n "$IF" ] || exit 0
R="-i $IF -p udp --dport @HOP@:@HOPEND@ -j REDIRECT --to-ports @U@"
case "$1" in
  add) iptables -t nat -C PREROUTING $R 2>/dev/null || iptables -t nat -I PREROUTING $R
       if command -v ip6tables >/dev/null 2>&1; then ip6tables -t nat -C PREROUTING $R 2>/dev/null || ip6tables -t nat -I PREROUTING $R 2>/dev/null; fi ;;
  del) while iptables -t nat -D PREROUTING $R 2>/dev/null; do :; done
       if command -v ip6tables >/dev/null 2>&1; then while ip6tables -t nat -D PREROUTING $R 2>/dev/null; do :; done; fi ;;
esac
exit 0
NAT
  sed -i "s|@HOP@|$HOP|g; s|@HOPEND@|$((HOP + __HOPSIZE__ - 1))|g; s|@U@|$U|g" /usr/local/sbin/vedomyj-proto-nat
  chmod 755 /usr/local/sbin/vedomyj-proto-nat
  NATPRE="ExecStartPre=+/usr/local/sbin/vedomyj-proto-nat add"
  NATPOST="ExecStopPost=+/usr/local/sbin/vedomyj-proto-nat del"
fi
cat > /etc/systemd/system/vedomyj-proto.service <<UNIT
[Unit]
Description=VEDOMYJ VPN own protocol (Xray)
After=network-online.target
Wants=network-online.target

[Service]
User=nobody
Group=$G
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
$NATPRE
ExecStart=$X run -c /usr/local/etc/xray-proto/config.json
$NATPOST
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  ufw allow $P1/tcp >/dev/null 2>&1; ufw allow $P2/tcp >/dev/null 2>&1; ufw allow $U/udp >/dev/null 2>&1
  ufw allow $P3/tcp >/dev/null 2>&1; ufw allow $U2/udp >/dev/null 2>&1
  [ "$HOP" != 0 ] && ufw allow $HOP:$((HOP + __HOPSIZE__ - 1))/udp >/dev/null 2>&1
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=$P1/tcp --add-port=$P2/tcp --add-port=$U/udp --add-port=$P3/tcp --add-port=$U2/udp >/dev/null 2>&1
  [ "$HOP" != 0 ] && firewall-cmd --permanent --add-port=$HOP-$((HOP + __HOPSIZE__ - 1))/udp >/dev/null 2>&1
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
systemctl daemon-reload
systemctl enable vedomyj-proto >/dev/null 2>&1 || true
systemctl restart vedomyj-proto >/dev/null 2>&1
sleep 2
systemctl is-active --quiet vedomyj-proto || fail proto_service
echo "PULT_RESULT:$P1|$P2|$U|$HOP|$HAVE|$ENC|$P3|$U2|$PIN"
"""


def proto_script(dial: dict, uuid: str, password: str, iface: str = "") -> str:
    """Скрипт своего протокола. Диалект, UUID и пароль проверяются строго — они попадают в настройки ядра.
    iface — только для проверки на GitHub (сетевое пространство); на сервере — интерфейс маршрута по умолчанию."""
    import json
    from . import dialect
    try:
        dial = dialect.check(dial, full=True)
    except ValueError as exc:
        raise VpsError("неверные параметры своего протокола") from exc
    if not re.fullmatch(_RX_UUID, uuid or "") or not _RX_SECRET.fullmatch(password or "") \
            or (iface and not _RX_IFACE.fullmatch(iface)):
        raise VpsError("неверные параметры своего протокола")
    cfg = json.dumps(proto_server_config(dial, uuid, password), separators=(",", ":"), ensure_ascii=True)
    pad_rx = re.escape(dial["encPad"]).replace("\\-", "-")
    return (PROTO_SCRIPT.replace("__CONFIG__", cfg).replace("__MIN__", ".".join(str(x) for x in dialect.PROTO_MIN))
            .replace("__PORTS__", " ".join(str(p) for p in dialect.PORTS))
            .replace("__UPORTS__", " ".join(str(p) for p in dialect.UPORTS))
            .replace("__HPORTS__", " ".join(str(p) for p in dialect.HPORTS)).replace("__HOST__", dial["host"])
            .replace("__HOPFIRST__", str(dialect.HOP_FIRST)).replace("__HOPBLOCKS__", str(dialect.HOP_BLOCKS))
            .replace("__HOPSIZE__", str(dialect.HOP_SIZE)).replace("__HOP__", str(dial["hop"]))
            .replace("__PADRX__", pad_rx).replace("__PAD__", dial["encPad"]).replace("__IFACE__", iface))


def parse_proto_result(result: str) -> dict:
    """Ответ скрипта: «TCP|HTTP|UDP|начало прыжков (0 — без них)|версия Xray|открытая часть ключа|HTTPS|QUIC|отпечаток
    сертификата» (1.36); без трёх последних — сервер 1.28–1.35; ответ 1.26 («порт|версия|ключ») — только вариант TCP."""
    from . import dialect
    r = (result or "").strip()
    new = re.fullmatch(r"(.+)\|(\d{2,5})\|(\d{2,5})\|([0-9a-f]{64})", r)
    if new:
        base = parse_proto_result(new.group(1))
        p3, pq = int(new.group(2)), int(new.group(3))
        if not base.get("udp") or p3 not in dialect.HPORTS or pq not in dialect.UPORTS or pq == base["udp"]:
            raise VpsError("сервер прислал непонятный ответ")
        return dict(base, https=p3, quic=pq, pin=new.group(4))
    m = re.fullmatch(r"(\d{2,5})\|(\d{2,5})\|(\d{2,5})\|(\d{1,5})\|([0-9][0-9.]{2,20})\|(" + _RX_VLESSENC.pattern + ")", r)
    if m:
        p1, p2, pu, hop = (int(m.group(i)) for i in range(1, 5))
        if p1 not in dialect.PORTS or p2 not in dialect.PORTS or p1 == p2 or pu not in dialect.UPORTS \
                or not (hop == 0 or (dialect.HOP_FIRST <= hop < dialect.HOP_FIRST + dialect.HOP_BLOCKS * dialect.HOP_SIZE
                                     and (hop - dialect.HOP_FIRST) % dialect.HOP_SIZE == 0)):
            raise VpsError("сервер прислал непонятный ответ")
        return {"tcp": p1, "http": p2, "udp": pu, "hop": hop, "ver": m.group(5), "enc": m.group(6), "https": 0, "quic": 0,
                "pin": ""}
    m = re.fullmatch(r"(\d{2,5})\|([0-9][0-9.]{2,20})\|(" + _RX_VLESSENC.pattern + ")", r)
    if not m or int(m.group(1)) not in dialect.PORTS:
        raise VpsError("сервер прислал непонятный ответ")
    return {"tcp": int(m.group(1)), "http": 0, "udp": 0, "hop": 0, "ver": m.group(2), "enc": m.group(3), "https": 0,
            "quic": 0, "pin": ""}


def _proto_ok(uuid: str, password: str, enc: str, port: int) -> None:
    if not re.fullmatch(_RX_UUID, uuid or "") or not _RX_SECRET.fullmatch(password or "") \
            or not _RX_VLESSENC.fullmatch(enc or "") or not (0 < int(port) < 65536):
        raise VpsError("неверные параметры своего протокола")


def make_proto_link(host: str, port: int, uuid: str, enc: str, dial: dict, password: str, name: str) -> str:
    """Вариант TCP: VLESS с шифрованием поверх голого TCP, диалект — в маскировке fm."""
    import json
    from . import dialect
    try:
        dial = dialect.check(dial)
    except ValueError as exc:
        raise VpsError("неверные параметры своего протокола") from exc
    _proto_ok(uuid, password, enc, port)
    fm = json.dumps(dialect.mask(dial, password), separators=(",", ":"), ensure_ascii=True)
    hp = f"[{host}]" if ":" in host else host
    return (f"vless://{uuid}@{hp}:{int(port)}?encryption={enc}&type=raw&security=none&fm={quote(fm, safe='')}"
            f"#{quote(name)}")


def make_proto_http_link(host: str, port: int, uuid: str, enc: str, dial: dict, name: str) -> str:
    """Вариант HTTP («нарезка»): XHTTP по обычному HTTP, путь и сайт — из диалекта."""
    import json
    from . import dialect
    try:
        dial = dialect.check(dial, full=True)
    except ValueError as exc:
        raise VpsError("неверные параметры своего протокола") from exc
    _proto_ok(uuid, "x" * 16, enc, port)
    extra = json.dumps(dialect.xhttp_extra(dial), separators=(",", ":"), ensure_ascii=True)
    hp = f"[{host}]" if ":" in host else host
    return (f"vless://{uuid}@{hp}:{int(port)}?encryption={enc}&type=xhttp&security=none"
            f"&path={quote(dial['path'], safe='')}&host={quote(dial['host'], safe='')}&mode=packet-up"
            f"&extra={quote(extra, safe='')}#{quote(name)}")


def make_proto_udp_link(host: str, port: int, uuid: str, enc: str, dial: dict, password: str, name: str,
                        hop: int = 0) -> str:
    """Вариант UDP: mKCP под видом RTP, прыжки по блоку портов hop… (0 — без прыжков)."""
    import json
    from . import dialect
    try:
        dial = dialect.check(dict(dial, hop=hop or dial.get("hop")), full=True)
    except ValueError as exc:
        raise VpsError("неверные параметры своего протокола") from exc
    _proto_ok(uuid, password, enc, port)
    fm = json.dumps(dialect.udp_mask(dial, password, client=True, hop_ip=host if hop else ""), separators=(",", ":"), ensure_ascii=True)
    hp = f"[{host}]" if ":" in host else host
    return (f"vless://{uuid}@{hp}:{int(port)}?encryption={enc}&type=kcp&security=none&fm={quote(fm, safe='')}"
            f"#{quote(name)}")


def make_proto_https_link(host: str, port: int, uuid: str, dial: dict, pin: str, name: str) -> str:
    """1.36, вариант HTTPS: XHTTP одним потоком (stream-one) по TLS; сертификат самоподписанный на имя «сайта»
    диалекта — клиент закрепляет его отпечаток (pcs). Шифрования VLESS не нужно: есть TLS."""
    import json
    from . import dialect
    try:
        dial = dialect.check(dial, full=True)
    except ValueError as exc:
        raise VpsError("неверные параметры своего протокола") from exc
    if not re.fullmatch(_RX_UUID, uuid or "") or not re.fullmatch(r"[0-9a-f]{64}", pin or "") or not (0 < int(port) < 65536):
        raise VpsError("неверные параметры своего протокола")
    extra = json.dumps(dialect.xhttp_extra(dial), separators=(",", ":"), ensure_ascii=True)
    hp = f"[{host}]" if ":" in host else host
    return (f"vless://{uuid}@{hp}:{int(port)}?encryption=none&type=xhttp&security=tls&sni={quote(dial['host'], safe='')}"
            f"&alpn=h2&fp=chrome&pcs={pin}&path={quote(dial['path'], safe='')}&host={quote(dial['host'], safe='')}"
            f"&mode=stream-one&extra={quote(extra, safe='')}#{quote(name)}")


def make_proto_quic_link(host: str, port: int, dial: dict, password: str, pin: str, name: str) -> str:
    """1.36, вариант QUIC: Hysteria2 (QUIC, BBR) поверх Salamander, снаружи — заголовок RTP (fm); сертификат —
    тот же самоподписанный, закреплён отпечатком (pinSHA256)."""
    import json
    from . import dialect
    try:
        dial = dialect.check(dial, full=True)
    except ValueError as exc:
        raise VpsError("неверные параметры своего протокола") from exc
    if not _RX_SECRET.fullmatch(password or "") or not re.fullmatch(r"[0-9a-f]{64}", pin or "") or not (0 < int(port) < 65536):
        raise VpsError("неверные параметры своего протокола")
    fm = json.dumps(dialect.quic_mask(dial, password), separators=(",", ":"), ensure_ascii=True)
    hp = f"[{host}]" if ":" in host else host
    return (f"hysteria2://{password}@{hp}:{int(port)}/?sni={quote(dial['host'], safe='')}&alpn=h3&pinSHA256={pin}"
            f"&fm={quote(fm, safe='')}#{quote(name)}")


def make_proto_links(host: str, res: dict, uuid: str, dial: dict, password: str, name: str) -> list[tuple[str, str]]:
    """Все варианты по ответу скрипта: [(вариант, ссылка)] — TCP, HTTP, UDP (сколько поставил сервер)."""
    from . import dialect
    out = [("tcp", make_proto_link(host, res["tcp"], uuid, res["enc"], dial, password, name + dialect.KIND_NAMES["tcp"]))]
    if res.get("http"):
        out.append(("http", make_proto_http_link(host, res["http"], uuid, res["enc"], dial,
                                                 name + dialect.KIND_NAMES["http"])))
    if res.get("udp"):
        out.append(("udp", make_proto_udp_link(host, res["udp"], uuid, res["enc"], dial, password,
                                               name + dialect.KIND_NAMES["udp"], res.get("hop") or 0)))
    if res.get("https") and res.get("pin"):
        out.append(("https", make_proto_https_link(host, res["https"], uuid, dial, res["pin"],
                                                   name + dialect.KIND_NAMES["https"])))
    if res.get("quic") and res.get("pin"):
        out.append(("quic", make_proto_quic_link(host, res["quic"], dial, password, res["pin"],
                                                 name + dialect.KIND_NAMES["quic"])))
    return out


# ---------- 1.38: «Расписание» и «Стук в дверь» (pult/schedule.py) ----------
# Отдельная служба Xray vedomyj-sched на 9 своих портах (3 набора по TCP, HTTP, UDP); основной Xray, свой протокол,
# SSH — не трогаются. Настройки дней присылает программа (архив ~25 КБ), сервер каждую ночь сам собирает из них
# вчера+сегодня+завтра. Стук — маленькая служба на Python (vedomyj-knock): открывает порты расписания на 12 ч для
# адреса, приславшего подписанный пакет (iptables «recent»).

SCHED_ERRORS = {
    "sched_xray": "на сервере старое ядро Xray, а обновить его не вышло — у сервера нет доступа к GitHub",
    "sched_ports": "на сервере не нашлось свободных портов для расписания",
    "sched_keys": "Xray на сервере не создал ключ шифрования расписания",
    "sched_days": "сервер не принял настройки дней расписания",
    "sched_config": "Xray не принял настройки расписания",
    "sched_service": "расписание на сервере не запустилось",
    "sched_fw": "на сервере нет iptables, и его не удалось установить — стук в дверь не включить",
    "sched_python": "на сервере нет Python 3, и его не удалось установить — стук в дверь не включить",
    "sched_renew": "на сервере нет прежнего расписания — его нужно поставить заново",
}
ERRORS.update(SCHED_ERRORS)
STEPS.update({"sched": "Ставлю расписание на сервер", "knock": "Включаю стук в дверь"})
SCHED_DIR = "/usr/local/etc/xray-sched"
SCHED_PORT_FIRST, SCHED_PORT_LAST = 40000, 59999

KNOCK_DAEMON = r'''#!/usr/bin/env python3
# VEDOMYJ VPN: "knock" service. One signed UDP packet (time + random number + HMAC-SHA256) opens the schedule
# ports for the sender's address for 12 hours (iptables "recent" list vknock). Nothing is ever sent back.
import hashlib, hmac, os, socket, struct, sys, time
KEYS = "/usr/local/etc/xray-sched/keys"
conf = {}
for line in open(KEYS):
    if "=" in line:
        k, v = line.strip().split("=", 1)
        conf[k] = v
kkey = bytes.fromhex(conf["KNOCKKEY"])
port = int(conf["KP"])
seen = {}

def valid(pkt, now):
    if len(pkt) != 41 or pkt[0] != 1:
        return False
    body, mac = pkt[:-16], pkt[-16:]
    if not hmac.compare_digest(hmac.new(kkey, body, hashlib.sha256).digest()[:16], mac):
        return False
    if abs(now - struct.unpack(">Q", body[1:9])[0]) > 120:
        return False
    for k in [k for k, v in seen.items() if now - v > 300]:
        del seen[k]
    nonce = body[9:25]
    if nonce in seen:
        return False
    seen[nonce] = now
    return True

def allow(ip):
    try:
        with open("/proc/net/xt_recent/vknock", "w") as f:
            f.write("+" + ip + "\n")
    except OSError as exc:
        print("allow failed:", exc, file=sys.stderr, flush=True)

socks = []
for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    try:
        s = socket.socket(fam, socket.SOCK_DGRAM)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((addr, port))
        socks.append(s)
    except OSError:
        pass
if not socks:
    sys.exit("no socket")
import selectors
sel = selectors.DefaultSelector()
for s in socks:
    sel.register(s, selectors.EVENT_READ)
while True:
    for key, _ in sel.select():
        try:
            pkt, src = key.fileobj.recvfrom(256)
        except OSError:
            continue
        if valid(pkt, time.time()):
            ip = src[0]
            if ip.startswith("::ffff:"):
                ip = ip[7:]
            allow(ip)
'''

SCHED_SCRIPT = r"""#!/bin/bash
# VEDOMYJ VPN: "schedule" (the look of the own protocol changes every day by itself) + "knock" (the schedule ports
# are closed to everyone except addresses that sent a signed knock). SSH and other services are not touched.
say()  { echo "PULT_STEP:$1"; }
fail() { echo "PULT_ERROR:$1"; exit 1; }
[ "$(id -u)" = "0" ] || fail root
X=/usr/local/bin/xray
D=__DIR__
MODE=__MODE__
NEED=__MIN__
newer() { [ -n "$1" ] && [ "$(printf '%s\n%s\n' "$NEED" "$1" | sort -V | head -n1)" = "$NEED" ]; }
say sched
export DEBIAN_FRONTEND=noninteractive
HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
if ! newer "$HAVE"; then
  command -v curl >/dev/null 2>&1 || fail sched_xray
  XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh
  bash -c "$(curl -fsSL --retry 3 $XI)" @ install >/tmp/pult-xray-install.log 2>&1 \
    || bash -c "$(curl -fsSL --retry 3 $XI)" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1 || fail sched_xray
  HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')
  newer "$HAVE" || fail sched_xray
fi
pkg() {
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq "$@" >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$@" >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q "$@" >/dev/null 2>&1; fi
}
command -v iptables >/dev/null 2>&1 || pkg iptables
command -v iptables >/dev/null 2>&1 || fail sched_fw
command -v python3 >/dev/null 2>&1 || pkg python3
command -v python3 >/dev/null 2>&1 || fail sched_python
systemctl stop vedomyj-sched >/dev/null 2>&1 || true
G=nogroup; getent group nogroup >/dev/null 2>&1 || G=nobody
mkdir -p $D/days; chown root:$G $D; chmod 750 $D; chmod 700 $D/days  # the service (nobody) reads only config.json
if [ "$MODE" = renew ]; then
  [ -f $D/keys ] || fail sched_renew
  . $D/keys
else
  rm -f $D/days/*.json
  VE=$($X vlessenc 2>/dev/null)
  ENCS=$(printf '%s\n' "$VE" | grep -o '"encryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
  DECS=$(printf '%s\n' "$VE" | grep -o '"decryption": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')
  ENC=""; DEC=""; i=0
  for e in $ENCS; do
    i=$((i+1))
    if [ ${#e} -lt 300 ]; then ENC=$e; DEC=$(printf '%s\n' "$DECS" | sed -n "${i}p"); break; fi
  done
  NRX='^mlkem768x25519plus\.native\.[a-z0-9]+\.[A-Za-z0-9_-]{20,}$'
  printf '%s' "$ENC" | grep -qE "$NRX" || fail sched_keys
  printf '%s' "$DEC" | grep -qE "$NRX" || fail sched_keys
  TTL=$(printf '%s' "$DEC" | cut -d. -f3); DECKEY=$(printf '%s' "$DEC" | cut -d. -f4)
  used=" "
  tcp_busy() { ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE ":$1\$"; }
  udp_busy() { ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE ":$1\$"; }
  pick() {
    n=0
    while [ $n -lt 400 ]; do
      p=$(( __FIRST__ + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % (__LAST__ - __FIRST__ + 1) ))
      n=$((n+1))
      case "$used" in *" $p "*) continue ;; esac
      tcp_busy $p && continue; udp_busy $p && continue
      used="$used$p "; echo $p; return 0
    done
    return 1
  }
  for v in S0T S0H S0U S1T S1H S1U S2T S2H S2U KP; do
    p=$(pick) || fail sched_ports
    eval "$v=$p"
  done
  umask 077
  cat > $D/keys <<KEYS
TTL=$TTL
DECKEY=$DECKEY
ENC=$ENC
S0T=$S0T
S0H=$S0H
S0U=$S0U
S1T=$S1T
S1H=$S1H
S1U=$S1U
S2T=$S2T
S2H=$S2H
S2U=$S2U
KP=$KP
KNOCKKEY=__KNOCKKEY__
KNOCK=__KNOCK__
KEYS
  umask 022
fi
chmod 600 $D/keys
# day pieces from the app (a few dozen KB): days/<day>.json = "inbound,inbound,inbound"
printf '%s' '__DAYS__' | base64 -d | tar xz -C $D/days 2>/dev/null || fail sched_days
ls $D/days/*.json >/dev/null 2>&1 || fail sched_days
for f in $D/days/*.json; do case "$(basename $f .json)" in ''|*[!0-9]*) rm -f "$f" ;; esac; done
cat > /usr/local/sbin/vedomyj-sched-day <<'DAY'
#!/bin/bash
# VEDOMYJ VPN: builds today's config of the schedule service: yesterday + today + tomorrow (the day starts at
# 01:00 UTC). After the last prepared day the service keeps the last days (the app asks to renew in time).
D=/usr/local/etc/xray-sched
X=/usr/local/bin/xray
. $D/keys
G=nogroup; getent group nogroup >/dev/null 2>&1 || G=nobody
T=$(( ($(date +%s) - 3600) / 86400 ))
L=$(ls $D/days | sed 's/\.json$//' | grep -E '^[0-9]+$' | sort -n | tail -n1)
[ -n "$L" ] || exit 1
[ $T -gt $L ] && T=$L
{
  printf '{"log":{"loglevel":"warning"},"inbounds":['
  first=1
  for d in $((T-1)) $T $((T+1)); do
    [ -f $D/days/$d.json ] || continue
    [ $first = 1 ] || printf ','
    cat $D/days/$d.json; first=0
  done
  printf '],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],'
  printf '"routing":{"rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"block"}]}}'
} > $D/config.next.json
sed -i "s|__TTL__|$TTL|g; s|__DECKEY__|$DECKEY|g; s|\"__S0T__\"|$S0T|g; s|\"__S0H__\"|$S0H|g; s|\"__S0U__\"|$S0U|g; s|\"__S1T__\"|$S1T|g; s|\"__S1H__\"|$S1H|g; s|\"__S1U__\"|$S1U|g; s|\"__S2T__\"|$S2T|g; s|\"__S2H__\"|$S2H|g; s|\"__S2U__\"|$S2U|g" $D/config.next.json
chown root:$G $D/config.next.json; chmod 640 $D/config.next.json
XRAY_LOCATION_ASSET=/usr/local/share/xray $X run -test -c $D/config.next.json >/tmp/vedomyj-sched-test.log 2>&1 || { rm -f $D/config.next.json; exit 1; }
if cmp -s $D/config.next.json $D/config.json; then rm -f $D/config.next.json
else mv -f $D/config.next.json $D/config.json; systemctl is-enabled --quiet vedomyj-sched 2>/dev/null && systemctl restart vedomyj-sched; fi
for f in $D/days/*.json; do n=$(basename $f .json); [ "$n" -lt $((T-2)) ] 2>/dev/null && rm -f "$f"; done
echo "$T" > $D/today
exit 0
DAY
chmod 755 /usr/local/sbin/vedomyj-sched-day
cat > /usr/local/sbin/vedomyj-sched-fw <<'FW'
#!/bin/bash
# VEDOMYJ VPN: the schedule ports accept new connections only from addresses that knocked (12 h).
D=/usr/local/etc/xray-sched
. $D/keys
[ "$KNOCK" = 1 ] || exit 0
rules() {
  for p in $S0T $S0H $S1T $S1H $S2T $S2H; do
    echo "-p tcp --dport $p -m conntrack --ctstate NEW -m recent ! --rcheck --name vknock --seconds 43200 -j DROP"
  done
  for p in $S0U $S1U $S2U; do
    echo "-p udp --dport $p -m conntrack --ctstate NEW -m recent ! --rcheck --name vknock --seconds 43200 -j DROP"
  done
}
for t in iptables ip6tables; do
  command -v $t >/dev/null 2>&1 || continue
  rules | while read -r r; do
    case "$1" in
      add) $t -C INPUT $r 2>/dev/null || $t -I INPUT $r 2>/dev/null ;;
      del) while $t -D INPUT $r 2>/dev/null; do :; done ;;
    esac
  done
done
exit 0
FW
chmod 755 /usr/local/sbin/vedomyj-sched-fw
cat > /usr/local/sbin/vedomyj-knock <<'KNOCKPY'
__DAEMON__
KNOCKPY
chmod 755 /usr/local/sbin/vedomyj-knock
cat > /etc/systemd/system/vedomyj-sched.service <<UNIT
[Unit]
Description=VEDOMYJ VPN schedule (own protocol, a new look every day)
After=network-online.target
Wants=network-online.target

[Service]
User=nobody
Group=$G
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStartPre=+/usr/local/sbin/vedomyj-sched-fw add
ExecStart=$X run -c $D/config.json
ExecStopPost=+/usr/local/sbin/vedomyj-sched-fw del
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/vedomyj-sched-day.service <<UNIT
[Unit]
Description=VEDOMYJ VPN schedule: today's config

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vedomyj-sched-day
UNIT
cat > /etc/systemd/system/vedomyj-sched-day.timer <<UNIT
[Unit]
Description=VEDOMYJ VPN schedule: every day at 01:00 UTC

[Timer]
OnCalendar=*-*-* 01:00:20 UTC
OnBootSec=20
Persistent=true

[Install]
WantedBy=timers.target
UNIT
cat > /etc/systemd/system/vedomyj-knock.service <<UNIT
[Unit]
Description=VEDOMYJ VPN knock (opens the schedule ports for 12 h after a signed packet)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/env python3 /usr/local/sbin/vedomyj-knock
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
/usr/local/sbin/vedomyj-sched-day || fail sched_config
. $D/keys
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  for p in $S0T $S0H $S1T $S1H $S2T $S2H; do ufw allow $p/tcp >/dev/null 2>&1; done
  for p in $S0U $S1U $S2U $KP; do ufw allow $p/udp >/dev/null 2>&1; done
fi
if command -v firewall-cmd >/dev/null 2>&1; then
  for p in $S0T $S0H $S1T $S1H $S2T $S2H; do firewall-cmd --permanent --add-port=$p/tcp >/dev/null 2>&1; done
  for p in $S0U $S1U $S2U $KP; do firewall-cmd --permanent --add-port=$p/udp >/dev/null 2>&1; done
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
systemctl daemon-reload
systemctl enable vedomyj-sched vedomyj-sched-day.timer >/dev/null 2>&1 || true
systemctl restart vedomyj-sched >/dev/null 2>&1
systemctl restart vedomyj-sched-day.timer >/dev/null 2>&1
if [ "$KNOCK" = 1 ]; then
  say knock
  systemctl enable vedomyj-knock >/dev/null 2>&1 || true
  systemctl restart vedomyj-knock >/dev/null 2>&1
else
  systemctl disable --now vedomyj-knock >/dev/null 2>&1 || true
fi
sleep 2
systemctl is-active --quiet vedomyj-sched || fail sched_service
if [ "$KNOCK" = 1 ]; then systemctl is-active --quiet vedomyj-knock || fail sched_service; fi
L=$(ls $D/days | sed 's/\.json$//' | grep -E '^[0-9]+$' | sort -n | tail -n1)
echo "PULT_RESULT:$S0T,$S0H,$S0U,$S1T,$S1H,$S1U,$S2T,$S2H,$S2U|$KP|$HAVE|$ENC|$L|$KNOCK"
"""


def sched_script(key: str, uid: str, password: str, knock: bool = True, renew: bool = False,
                 first_day: int | None = None, days: int | None = None) -> str:
    """Скрипт расписания. Настройки дней (с first_day на days дней) — сжатым архивом внутри скрипта."""
    import base64
    import io
    import tarfile
    from . import dialect, schedule
    schedule.check_key(key)
    if not re.fullmatch(_RX_UUID, uid or "") or not _RX_SECRET.fullmatch(password or ""):
        raise VpsError("неверные параметры расписания")
    first = schedule.day_of() - 1 if first_day is None else first_day
    pieces = schedule.server_days(key, uid, password, first, days or schedule.DAYS + 2)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        for d, text in pieces.items():
            b = text.encode()
            ti = tarfile.TarInfo(f"{d}.json")
            ti.size, ti.mtime, ti.mode = len(b), 0, 0o640
            tf.addfile(ti, io.BytesIO(b))
    packed = base64.b64encode(buf.getvalue()).decode()
    return (SCHED_SCRIPT.replace("__DAEMON__", KNOCK_DAEMON.strip("\n")).replace("__DAYS__", packed)
            .replace("__DIR__", SCHED_DIR).replace("__MODE__", "renew" if renew else "install")
            .replace("__MIN__", ".".join(str(x) for x in dialect.PROTO_MIN))
            .replace("__FIRST__", str(SCHED_PORT_FIRST)).replace("__LAST__", str(SCHED_PORT_LAST))
            .replace("__KNOCKKEY__", schedule.knock_key(key).hex()).replace("__KNOCK__", "1" if knock else "0"))


def parse_sched_result(result: str) -> dict:
    """Ответ: «9 портов через запятую|порт стука|версия Xray|открытая часть ключа VLESS|последний день|стук 0/1»."""
    m = re.fullmatch(r"((?:\d{2,5},){8}\d{2,5})\|(\d{2,5})\|([0-9][0-9.]{2,20})\|(" + _RX_VLESSENC.pattern
                     + r")\|(\d{4,6})\|([01])", (result or "").strip())
    if not m:
        raise VpsError("сервер прислал непонятный ответ")
    p = [int(x) for x in m.group(1).split(",")]
    if any(not (0 < x < 65536) for x in p + [int(m.group(2))]):
        raise VpsError("сервер прислал непонятный ответ")
    return {"ports": [p[0:3], p[3:6], p[6:9]], "kp": int(m.group(2)), "ver": m.group(3), "enc": m.group(4),
            "until": int(m.group(5)), "knock": m.group(6) == "1"}
