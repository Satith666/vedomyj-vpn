package com.pultvpn.app.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Мастер своего сервера (VPS): тот же скрипт, что в программе для Windows. Ставит Xray с VLESS + Reality
 * (порт 443) и запасным входом XHTTP + Reality (8443). Пароль от сервера человек вводит в приложении,
 * он нигде не сохраняется. Ссылки собирает приложение по строгим шаблонам.
 */
public final class Vps {
    private Vps() {
    }

    public static final String SNI = "www.microsoft.com";
    public static final int PORT_TCP = 443;
    public static final int PORT_XHTTP = 8443;

    public static final class VpsError extends Exception {
        public VpsError(String msg) {
            super(msg);
        }
    }

    public static String step(String key) {
        switch (key) {
            case "packages": return Text.t("Ставлю нужные пакеты на сервер", "Installing packages on the server");
            case "xray": return Text.t("Ставлю Xray на сервер", "Installing Xray on the server");
            case "keys": return Text.t("Создаю ключи", "Creating keys");
            case "config": return Text.t("Записываю настройки сервера", "Writing server settings");
            case "tune": return Text.t("Включаю ускорение BBR и открываю порты", "Enabling BBR and opening ports");
            case "start": return Text.t("Запускаю Xray на сервере", "Starting Xray on the server");
            case "awg": return Text.t("Ставлю AmneziaWG на сервер", "Installing AmneziaWG on the server");
            case "peer": return Text.t("Добавляю устройство на сервер", "Adding a device to the server");
            case "xdns": return Text.t("Ставлю DNS-туннель на сервер", "Installing the DNS tunnel on the server");
            case "proto": return Text.t("Ставлю свой протокол на сервер", "Installing the own protocol on the server");
            case "warp": return Text.t("Подключаю сервер к WARP и проверяю его", "Connecting the server to WARP and testing it");
            case "warpapply": return Text.t("Меняю выход сервера и перезапускаю Xray", "Changing the server exit and restarting Xray");
            default: return key;
        }
    }

    public static String error(String key) {
        switch (key) {
            case "root": return Text.t("нужен вход под пользователем root (в панели хостинга он обычно и выдаётся)",
                    "you need to log in as root (hosting panels usually give you root)");
            case "os": return Text.t("на сервере неподходящая система — нужна Ubuntu, Debian, CentOS, AlmaLinux или Rocky",
                    "unsupported system on the server — Ubuntu, Debian, CentOS, AlmaLinux or Rocky is needed");
            case "install": return Text.t("не удалось установить Xray — у сервера нет доступа к GitHub или закончилось место",
                    "could not install Xray — the server can't reach GitHub or is out of disk space");
            case "keys": return Text.t("Xray не создал ключи", "Xray did not create keys");
            case "port": return Text.t("порт " + PORT_TCP + " на сервере занят другой программой (например, сайтом)",
                    "port " + PORT_TCP + " on the server is used by another program (for example, a website)");
            case "config": return Text.t("Xray не принял настройки", "Xray rejected the settings");
            case "awg_os": return Text.t("AmneziaWG программа ставит только на Ubuntu (22.04 или новее)",
                    "the app installs AmneziaWG only on Ubuntu (22.04 or newer)");
            case "awg_install": return Text.t("не удалось установить AmneziaWG — у сервера нет доступа к репозиторию Amnezia или закончилось место",
                    "could not install AmneziaWG — the server can't reach the Amnezia repository or is out of space");
            case "awg_repo": return Text.t("сервер не смог подключить репозиторий Amnezia (launchpad.net) — проверь, что у сервера есть интернет, и попробуй снова",
                    "the server could not add the Amnezia repository (launchpad.net) — check that the server has internet and try again");
            case "awg_build": return Text.t("модуль AmneziaWG не собрался для ядра сервера — обнови систему сервера (apt upgrade), перезагрузи его и попробуй снова",
                    "the AmneziaWG module did not build for the server kernel — update the server system (apt upgrade), reboot it and try again");
            case "awg_module": return Text.t("модуль AmneziaWG не загрузился — обнови систему сервера, перезагрузи его и попробуй снова",
                    "the AmneziaWG module did not load — update the server system, reboot it and try again");
            case "awg_service": return Text.t("AmneziaWG на сервере не запустился", "AmneziaWG did not start on the server");
            case "noawg": return Text.t("на сервере нет AmneziaWG, установленного программой — сначала нажми «AmneziaWG 2.0»",
                    "the server has no AmneziaWG installed by the app — press “AmneziaWG 2.0” first");
            case "awg_full": return Text.t("на сервере уже 248 устройств — больше не поместится", "the server already has 248 devices — no more fit");
            case "xdns_xray": return Text.t("на сервере старое ядро Xray, а обновить его не вышло — у сервера нет доступа к GitHub",
                    "the server has an old Xray core and it could not be updated — the server has no access to GitHub");
            case "xdns_dns53": return Text.t("на сервере уже работает свой DNS-сервер на порту 53 — DNS-туннель с ним не уживётся",
                    "the server already runs its own DNS server on port 53 — the DNS tunnel can't share it");
            case "xdns_port": return Text.t("порт " + XDNS_PORT + " на сервере занят другой программой",
                    "port " + XDNS_PORT + " on the server is used by another program");
            case "xdns_config": return Text.t("Xray не принял настройки DNS-туннеля", "Xray did not accept the DNS tunnel settings");
            case "xdns_service": return Text.t("DNS-туннель на сервере не запустился", "The DNS tunnel did not start on the server");
            case "xdns_fw": return Text.t("на сервере нет iptables, и его не удалось установить",
                    "the server has no iptables, and it could not be installed");
            case "xdns_keys": return Text.t("Xray на сервере не создал ключ шифрования туннеля",
                    "Xray on the server did not create the tunnel encryption key");
            case "proto_xray": return Text.t("на сервере старое ядро Xray, а обновить его не вышло — у сервера нет доступа к GitHub",
                    "the server has an old Xray core and it could not be updated — the server has no access to GitHub");
            case "proto_port": return Text.t("на сервере заняты обычные порты HTTP (80, 8080, 8880, 2052, 2082, 2086, 2095) — нужно два свободных",
                    "the usual HTTP ports on the server are busy (80, 8080, 8880, 2052, 2082, 2086, 2095) — two free ones are needed");
            case "proto_uport": return Text.t("на сервере заняты порты UDP для видеозвонков (3478–3481, 5349, 19302–19304) — нужно два свободных",
                    "the UDP ports for video calls on the server are busy (3478–3481, 5349, 19302–19304) — two free ones are needed");
            case "proto_hport": return Text.t("на сервере заняты порты HTTPS (8443, 2053, 2083, 2087, 2096, 9443) — нужен один свободный",
                    "the HTTPS ports on the server are busy (8443, 2053, 2083, 2087, 2096, 9443) — one free port is needed");
            case "proto_cert": return Text.t("на сервере не получилось сделать сертификат для HTTPS и QUIC (нет openssl)",
                    "could not make a certificate for HTTPS and QUIC on the server (no openssl)");
            case "proto_keys": return Text.t("Xray на сервере не создал ключ шифрования протокола",
                    "Xray on the server did not create the protocol encryption key");
            case "proto_config": return Text.t("Xray не принял настройки своего протокола", "Xray did not accept the own protocol settings");
            case "proto_service": return Text.t("свой протокол на сервере не запустился", "the own protocol did not start on the server");
            case "service": return Text.t("Xray на сервере не запустился", "Xray did not start on the server");
            case "warpreg": return Text.t("Cloudflare не выдал WARP этому серверу (сеть сервера не пускает к Cloudflare или лимит) — попробуй позже",
                    "Cloudflare did not give WARP to this server (the server network blocks Cloudflare or a limit) — try later");
            case "warptest": return Text.t("WARP с сервера не заработал (Cloudflare не ответил «warp=on») — конфиг сервера не менялся",
                    "WARP did not work from the server (Cloudflare did not answer «warp=on») — the server config is unchanged");
            case "warpapply": return Text.t("новый конфиг Xray не запустился — вернул прежний", "the new Xray config did not start — the previous one is back");
            case "noxray": return Text.t("на сервере нет Xray, установленного программой — сначала настрой сервер мастером",
                    "the server has no Xray installed by the program — set up the server with the wizard first");
            case "python": return Text.t("на сервере нет python3, и его не удалось установить",
                    "the server has no python3 and it could not be installed");
            case "newconfig": return Text.t("новая версия Xray не приняла настройки сервера — вернул прежнюю, всё работает как раньше",
                    "the new Xray version rejected the server settings — the previous one is back, everything works as before");
            default: return key;
        }
    }

    static final String SCRIPT = "#!/bin/bash\n"
            + "# VEDOMYJ VPN: installs Xray (VLESS + Reality and XHTTP + Reality) with the official XTLS installer.\n"
            + "say()  { echo \"PULT_STEP:$1\"; }\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "export DEBIAN_FRONTEND=noninteractive\n"
            + "say packages\n"
            + "if command -v apt-get >/dev/null 2>&1; then\n"
            + "  apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq curl unzip openssl >/dev/null 2>&1\n"
            + "elif command -v dnf >/dev/null 2>&1; then\n"
            + "  dnf install -y -q curl unzip openssl >/dev/null 2>&1\n"
            + "elif command -v yum >/dev/null 2>&1; then\n"
            + "  yum install -y -q curl unzip openssl >/dev/null 2>&1\n"
            + "else\n"
            + "  fail os\n"
            + "fi\n"
            + "command -v curl >/dev/null 2>&1 || fail os\n"
            + "if command -v ss >/dev/null 2>&1 && ss -ltnp 2>/dev/null | grep -E ':__PORT_TCP__\\b' | grep -vq xray; then fail port; fi\n"
            + "say xray\n"
            + "# official installer; it asks the GitHub API for the latest version, which sometimes refuses (rate limit) -\n"
            + "# retry, then install a known good version without asking the API\n"
            + "XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh\n"
            + "for a in 1 2; do\n"
            + "  bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install >/tmp/pult-xray-install.log 2>&1 && break\n"
            + "  sleep 5\n"
            + "done\n"
            + "[ -x /usr/local/bin/xray ] || bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1\n"
            + "XRAY=/usr/local/bin/xray\n"
            + "[ -x \"$XRAY\" ] || { tail -n 15 /tmp/pult-xray-install.log 2>/dev/null | sed 's/^/PULT_LOG:/'; fail install; }\n"
            + "say keys\n"
            + "UUID=$($XRAY uuid | tr -d ' \\r\\n')\n"
            + "KEYS=$($XRAY x25519)\n"
            + "PRIV=$(echo \"$KEYS\" | grep -i 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \\r')\n"
            + "PUB=$(echo \"$KEYS\" | grep -iE 'public|password' | grep -vi 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \\r')\n"
            + "SID=$(openssl rand -hex 8)\n"
            + "XPATH=$(openssl rand -hex 6)\n"
            + "[ -n \"$UUID\" ] && [ -n \"$PRIV\" ] && [ -n \"$PUB\" ] || fail keys\n"
            + "say config\n"
            + "# 1.38.3: the main entry listens on IPv4 and IPv6 at once (if the kernel has IPv6); the global IPv6 address\n"
            + "# goes to the client as a spare entry (a ban of the IPv4 address often leaves IPv6 working)\n"
            + "LISTEN=0.0.0.0\n"
            + "grep -q . /proc/net/if_inet6 2>/dev/null && LISTEN=\"::\"  # /proc files always have size 0: read them\n"
            + "IP6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^(f[cd]|fe80)' | head -n1)\n"
            + "mkdir -p /usr/local/etc/xray\n"
            + "cat > /usr/local/etc/xray/config.json <<JSON\n"
            + "{\n"
            + "  \"log\": {\"loglevel\": \"warning\"},\n"
            + "  \"inbounds\": [\n"
            + "    {\"tag\": \"reality\", \"listen\": \"$LISTEN\", \"port\": __PORT_TCP__, \"protocol\": \"vless\",\n"
            + "     \"settings\": {\"clients\": [{\"id\": \"$UUID\", \"flow\": \"xtls-rprx-vision\"}], \"decryption\": \"none\"},\n"
            + "     \"streamSettings\": {\"network\": \"tcp\", \"security\": \"reality\",\n"
            + "       \"realitySettings\": {\"dest\": \"__SNI__:443\", \"serverNames\": [\"__SNI__\"], \"privateKey\": \"$PRIV\", \"shortIds\": [\"$SID\"]}},\n"
            + "     \"sniffing\": {\"enabled\": true, \"destOverride\": [\"http\", \"tls\", \"quic\"], \"routeOnly\": true}},\n"
            + "    {\"tag\": \"xhttp\", \"listen\": \"$LISTEN\", \"port\": __PORT_XHTTP__, \"protocol\": \"vless\",\n"
            + "     \"settings\": {\"clients\": [{\"id\": \"$UUID\"}], \"decryption\": \"none\"},\n"
            + "     \"streamSettings\": {\"network\": \"xhttp\", \"xhttpSettings\": {\"path\": \"/$XPATH\"}, \"security\": \"reality\",\n"
            + "       \"realitySettings\": {\"dest\": \"__SNI__:443\", \"serverNames\": [\"__SNI__\"], \"privateKey\": \"$PRIV\", \"shortIds\": [\"$SID\"]}},\n"
            + "     \"sniffing\": {\"enabled\": true, \"destOverride\": [\"http\", \"tls\", \"quic\"], \"routeOnly\": true}}\n"
            + "  ],\n"
            + "  \"outbounds\": [{\"protocol\": \"freedom\", \"tag\": \"direct\"}, {\"protocol\": \"blackhole\", \"tag\": \"block\"}],\n"
            + "  \"routing\": {\"rules\": [{\"type\": \"field\", \"ip\": [\"geoip:private\"], \"outboundTag\": \"block\"}]}\n"
            + "}\n"
            + "JSON\n"
            + "if ! $XRAY run -test -c /usr/local/etc/xray/config.json >/dev/null 2>&1; then\n"
            + "  [ \"$LISTEN\" = \"::\" ] || fail config\n"
            + "  # IPv6 is there but not usable for listening - IPv4 only, as before\n"
            + "  sed -i 's/\"listen\": \"::\"/\"listen\": \"0.0.0.0\"/' /usr/local/etc/xray/config.json; IP6=\"\"\n"
            + "  $XRAY run -test -c /usr/local/etc/xray/config.json >/dev/null 2>&1 || fail config\n"
            + "fi\n"
            + "say tune\n"
            + "if ! grep -q 'tcp_congestion_control=bbr' /etc/sysctl.conf 2>/dev/null; then\n"
            + "  printf 'net.core.default_qdisc=fq\\nnet.ipv4.tcp_congestion_control=bbr\\n' >> /etc/sysctl.conf\n"
            + "fi\n"
            + "sysctl -p >/dev/null 2>&1 || true\n"
            + "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then\n"
            + "  ufw allow __PORT_TCP__/tcp >/dev/null 2>&1; ufw allow __PORT_XHTTP__/tcp >/dev/null 2>&1\n"
            + "fi\n"
            + "if command -v firewall-cmd >/dev/null 2>&1; then\n"
            + "  firewall-cmd --permanent --add-port=__PORT_TCP__/tcp >/dev/null 2>&1\n"
            + "  firewall-cmd --permanent --add-port=__PORT_XHTTP__/tcp >/dev/null 2>&1\n"
            + "  firewall-cmd --reload >/dev/null 2>&1 || true\n"
            + "fi\n"
            + "say start\n"
            + "systemctl enable xray >/dev/null 2>&1 || true\n"
            + "systemctl restart xray >/dev/null 2>&1\n"
            + "sleep 2\n"
            + "systemctl is-active --quiet xray || fail service\n"
            + "# copy of the main entry (keys, friends) for \"move to a new server\" - kept encrypted on the owner's computer\n"
            + "echo \"PULT_BACKUP:$(gzip -c /usr/local/etc/xray/config.json 2>/dev/null | base64 -w0 2>/dev/null)\"\n"
            + "echo \"PULT_RESULT:$UUID|$PUB|$SID|$XPATH|$IP6\"\n";

    public static String script() {
        return SCRIPT.replace("__PORT_TCP__", String.valueOf(PORT_TCP)).replace("__PORT_XHTTP__", String.valueOf(PORT_XHTTP))
                .replace("__SNI__", SNI);
    }

    // состояние своего сервера и ключи для друзей — те же скрипты, что в программе для Windows
    static final String STATUS_SCRIPT = "#!/bin/bash\n"
            + "up=$(cut -d. -f1 /proc/uptime 2>/dev/null)\n"
            + "load=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)\n"
            + "mem=$(free -m 2>/dev/null | awk '/^Mem:/ {print $3\"/\"$2}')\n"
            + "disk=$(df -h / 2>/dev/null | awk 'NR==2 {print $3\"/\"$2}')\n"
            + "iface=$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')\n"
            + "rx=0; tx=0\n"
            + "if [ -n \"$iface\" ] && [ -r /proc/net/dev ]; then\n"
            + "  rx=$(awk -v i=\"$iface:\" '$1==i {print $2}' /proc/net/dev); tx=$(awk -v i=\"$iface:\" '$1==i {print $10}' /proc/net/dev)\n"
            + "fi\n"
            + "xr=$(systemctl is-active xray 2>/dev/null)\n"
            + "conns=$(ss -tn state established 2>/dev/null | grep -cE ':(__PORT_TCP__|__PORT_XHTTP__)\\b')\n"
            + "clients=$(grep -o '\"id\": *\"[0-9a-fA-F-]\\{36\\}\"' /usr/local/etc/xray/config.json 2>/dev/null | sort -u | wc -l)\n"
            + "xv=$(/usr/local/bin/xray version 2>/dev/null | head -n1 | awk '{print $2}')\n"
            + "echo \"PULT_RESULT:${up:-0}|${load:-?}|${mem:-?}|${disk:-?}|${rx:-0}|${tx:-0}|${xr:-unknown}|${conns:-0}|${clients:-0}|${xv:-?}\"\n";

    static final String FRIEND_SCRIPT = "#!/bin/bash\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "CFG=/usr/local/etc/xray/config.json\n"
            + "XRAY=/usr/local/bin/xray\n"
            + "[ -f \"$CFG\" ] && [ -x \"$XRAY\" ] || fail noxray\n"
            + "command -v python3 >/dev/null 2>&1 || { apt-get install -y -qq python3 >/dev/null 2>&1 || fail python; }\n"
            + "ACTION=\"__ACTION__\"; TARGET=\"__UUID__\"\n"
            + "NEW=$($XRAY uuid | tr -d ' \\r')\n"
            + "[ \"$ACTION\" = \"add\" ] && TARGET=\"$NEW\"\n"
            + "OUT=$(python3 - \"$CFG\" \"$ACTION\" \"$TARGET\" <<'PY'\n"
            + "import json, sys\n"
            + "path, action, uid = sys.argv[1:4]\n"
            + "cfg = json.load(open(path))\n"
            + "priv = sid = xpath = \"\"\n"
            + "for ib in cfg.get(\"inbounds\", []):\n"
            + "    clients = ib.setdefault(\"settings\", {}).setdefault(\"clients\", [])\n"
            + "    if action == \"add\":\n"
            + "        c = {\"id\": uid}\n"
            + "        if ib.get(\"tag\") == \"reality\":\n"
            + "            c[\"flow\"] = \"xtls-rprx-vision\"\n"
            + "        clients.append(c)\n"
            + "    else:\n"
            + "        ib[\"settings\"][\"clients\"] = [c for c in clients if c.get(\"id\") != uid] or clients\n"
            + "    rs = ib.get(\"streamSettings\", {}).get(\"realitySettings\", {})\n"
            + "    priv = priv or rs.get(\"privateKey\", \"\")\n"
            + "    sid = sid or (rs.get(\"shortIds\") or [\"\"])[0]\n"
            + "    xpath = xpath or ib.get(\"streamSettings\", {}).get(\"xhttpSettings\", {}).get(\"path\", \"\").lstrip(\"/\")\n"
            + "json.dump(cfg, open(path[:-5] + \".new.json\", \"w\"), indent=1)\n"
            + "print(priv + \"|\" + sid + \"|\" + xpath)\n"
            + "PY\n"
            + ") || fail config\n"
            + "NEWCFG=/usr/local/etc/xray/config.new.json\n"
            + "$XRAY run -test -c \"$NEWCFG\" >/dev/null 2>&1 || { rm -f \"$NEWCFG\"; fail config; }\n"
            + "mv \"$NEWCFG\" \"$CFG\"\n"
            + "systemctl restart xray >/dev/null 2>&1\n"
            + "sleep 2\n"
            + "systemctl is-active --quiet xray || fail service\n"
            + "PRIV=${OUT%%|*}; REST=${OUT#*|}; SID=${REST%%|*}; XPATH=${REST#*|}\n"
            + "PUB=$($XRAY x25519 -i \"$PRIV\" | grep -iE 'public|password' | grep -vi 'private' | head -n1 | sed 's/.*: *//' | tr -d ' \\r')\n"
            + "IP6=\"\"\n"
            + "grep -q '\"listen\": \"::\"' \"$CFG\" && IP6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^(f[cd]|fe80)' | head -n1)\n"
            + "# copy of the main entry (keys, friends) for \"move to a new server\" - kept encrypted on the owner's computer\n"
            + "echo \"PULT_BACKUP:$(gzip -c /usr/local/etc/xray/config.json 2>/dev/null | base64 -w0 2>/dev/null)\"\n"
            + "echo \"PULT_RESULT:$TARGET|$PUB|$SID|$XPATH|$IP6\"\n";

    // 1.35.1: панель своего сервера — те же скрипты, что в программе для Windows (сверяет coretest)
    static final String UPDATE_SCRIPT = "#!/bin/bash\n"
            + "# Enigma: updates Xray with the official XTLS installer. Keys and settings stay as they are.\n"
            + "say()  { echo \"PULT_STEP:$1\"; }\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "X=/usr/local/bin/xray\n"
            + "[ -x \"$X\" ] || fail noxray\n"
            + "command -v curl >/dev/null 2>&1 || fail install\n"
            + "ver() { \"$X\" version 2>/dev/null | head -n1 | awk '{print $2}'; }\n"
            + "restart_all() {\n"
            + "  systemctl restart xray >/dev/null 2>&1\n"
            + "  for s in vedomyj-xdns vedomyj-proto vedomyj-icmp; do\n"
            + "    systemctl is-enabled --quiet \"$s\" 2>/dev/null && systemctl restart \"$s\" >/dev/null 2>&1\n"
            + "  done\n"
            + "}\n"
            + "OLD=$(ver)\n"
            + "say update\n"
            + "cp -f \"$X\" /usr/local/bin/xray.enigma-old || fail install\n"
            + "XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh\n"
            + "ok=0\n"
            + "for a in 1 2 3; do\n"
            + "  bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install >/tmp/enigma-xray-update.log 2>&1 && { ok=1; break; }\n"
            + "  sleep 5\n"
            + "done\n"
            + "if [ \"$ok\" != 1 ]; then\n"
            + "  # the GitHub API refused (rate limit): take the latest tag from the releases page, without the API\n"
            + "  TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/XTLS/Xray-core/releases/latest | sed 's#.*/tag/##')\n"
            + "  case \"$TAG\" in v[0-9]*) bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install --version \"$TAG\" >>/tmp/enigma-xray-update.log 2>&1 && ok=1 ;; esac\n"
            + "fi\n"
            + "if [ \"$ok\" != 1 ] || [ ! -x \"$X\" ]; then\n"
            + "  tail -n 15 /tmp/enigma-xray-update.log 2>/dev/null | sed 's/^/PULT_LOG:/'\n"
            + "  [ -x \"$X\" ] || cp -f /usr/local/bin/xray.enigma-old \"$X\"\n"
            + "  rm -f /usr/local/bin/xray.enigma-old; restart_all; fail install\n"
            + "fi\n"
            + "say check\n"
            + "bad=0\n"
            + "for c in /usr/local/etc/xray/config.json /usr/local/etc/xray-xdns/config.json /usr/local/etc/xray-proto/config.json /usr/local/etc/xray-icmp/config.json; do\n"
            + "  [ -f \"$c\" ] || continue\n"
            + "  XRAY_LOCATION_ASSET=/usr/local/share/xray \"$X\" run -test -c \"$c\" >/dev/null 2>&1 || bad=1\n"
            + "done\n"
            + "if [ \"$bad\" = 1 ]; then\n"
            + "  cp -f /usr/local/bin/xray.enigma-old \"$X\"; rm -f /usr/local/bin/xray.enigma-old; restart_all; fail newconfig\n"
            + "fi\n"
            + "rm -f /usr/local/bin/xray.enigma-old\n"
            + "# 1.38.3: the main entry also on IPv6 (spare address); config with IPv6 not accepted - left as it was\n"
            + "M=/usr/local/etc/xray/config.json\n"
            + "IP6=\"\"\n"
            + "if grep -q . /proc/net/if_inet6 2>/dev/null && [ -f \"$M\" ]; then\n"
            + "  if ! grep -q '\"listen\": \"::\"' \"$M\"; then\n"
            + "    cp -f \"$M\" \"$M.enigma-v4\"\n"
            + "    python3 - \"$M\" <<'PY' 2>/dev/null || cp -f \"$M.enigma-v4\" \"$M\"\n"
            + "import json, sys\n"
            + "p = sys.argv[1]\n"
            + "cfg = json.load(open(p))\n"
            + "for ib in cfg.get(\"inbounds\", []):\n"
            + "    if ib.get(\"tag\") in (\"reality\", \"xhttp\") and ib.get(\"listen\") == \"0.0.0.0\":\n"
            + "        ib[\"listen\"] = \"::\"\n"
            + "json.dump(cfg, open(p, \"w\"), indent=1)\n"
            + "PY\n"
            + "    XRAY_LOCATION_ASSET=/usr/local/share/xray \"$X\" run -test -c \"$M\" >/dev/null 2>&1 || cp -f \"$M.enigma-v4\" \"$M\"\n"
            + "    rm -f \"$M.enigma-v4\"\n"
            + "  fi\n"
            + "  grep -q '\"listen\": \"::\"' \"$M\" && \\\n"
            + "    IP6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^(f[cd]|fe80)' | head -n1)\n"
            + "fi\n"
            + "say start\n"
            + "restart_all\n"
            + "sleep 2\n"
            + "systemctl is-active --quiet xray || fail service\n"
            + "# copy of the main entry (keys, friends) for \"move to a new server\" - kept encrypted on the owner's computer\n"
            + "echo \"PULT_BACKUP:$(gzip -c /usr/local/etc/xray/config.json 2>/dev/null | base64 -w0 2>/dev/null)\"\n"
            + "echo \"PULT_RESULT:${OLD:-?}|$(ver)|$IP6\"\n";
    static final String RESTART_SCRIPT = "#!/bin/bash\n"
            + "# Enigma: restarts Xray (and the extra Enigma services, if they are on).\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "[ -x /usr/local/bin/xray ] || fail noxray\n"
            + "systemctl restart xray >/dev/null 2>&1\n"
            + "for s in vedomyj-xdns vedomyj-proto vedomyj-icmp; do\n"
            + "  systemctl is-enabled --quiet \"$s\" 2>/dev/null && systemctl restart \"$s\" >/dev/null 2>&1\n"
            + "done\n"
            + "sleep 2\n"
            + "systemctl is-active --quiet xray || fail service\n"
            + "echo \"PULT_RESULT:ok\"\n";
    static final String REBOOT_SCRIPT = "#!/bin/bash\n"
            + "# Enigma: reboots the server.\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "echo \"PULT_RESULT:ok\"\n"
            + "nohup setsid sh -c 'sleep 3; systemctl reboot || reboot' >/dev/null 2>&1 </dev/null &\n"
            + "exit 0\n";

    /** 1.38.5: «Выход через WARP» — сайты видят адрес Cloudflare, а не сервера. Копия pult/vps.py WARP_EXIT_SCRIPT. */
    static final String WARP_TAG = "warp-exit";
    static final String WARP_EXIT_SCRIPT = ""
            + "#!/bin/bash\n"
            + "# Enigma: outbound via Cloudflare WARP on the server (sites see a Cloudflare address, not this server)\n"
            + "say()  { echo \"PULT_STEP:$1\"; }\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "CFG=/usr/local/etc/xray/config.json\n"
            + "ACC=/usr/local/etc/xray/warp-exit.json\n"
            + "NEWCFG=/usr/local/etc/xray/config.new.json\n"
            + "XRAY=/usr/local/bin/xray\n"
            + "[ -f \"$CFG\" ] && [ -x \"$XRAY\" ] || fail noxray\n"
            + "command -v python3 >/dev/null 2>&1 || apt-get install -y -qq python3 >/dev/null 2>&1 || dnf install -y -q python3 >/dev/null 2>&1\n"
            + "command -v python3 >/dev/null 2>&1 || fail python\n"
            + "ACTION=\"__ACTION__\"\n"
            + "say warp\n"
            + "OUT=$(python3 - \"$ACTION\" \"$CFG\" \"$ACC\" \"$XRAY\" <<'PY'\n"
            + "import datetime, json, os, re, socket, ssl, subprocess, sys, time, urllib.request\n"
            + "action, cfg_path, acc_path, xray = sys.argv[1:5]\n"
            + "TAG = \"__TAG__\"\n"
            + "\n"
            + "def drop(cfg):\n"
            + "    cfg[\"outbounds\"] = [o for o in cfg.get(\"outbounds\", []) if o.get(\"tag\") != TAG]\n"
            + "    r = cfg.setdefault(\"routing\", {})\n"
            + "    r[\"rules\"] = [x for x in r.get(\"rules\", []) if x.get(\"outboundTag\") != TAG]\n"
            + "\n"
            + "def outbound(acc):\n"
            + "    return {\"tag\": TAG, \"protocol\": \"wireguard\",\n"
            + "            \"settings\": {\"secretKey\": acc[\"private_key\"],\n"
            + "                         \"address\": [a for a in (acc[\"v4\"] + \"/32\", acc[\"v6\"] + \"/128\" if acc.get(\"v6\") else \"\") if a],\n"
            + "                         \"peers\": [{\"publicKey\": acc[\"peer\"], \"endpoint\": \"__ENDPOINT__\", \"keepAlive\": 25}],\n"
            + "                         \"mtu\": 1280, \"noKernelTun\": True}}\n"
            + "\n"
            + "def register():\n"
            + "    out = subprocess.run([xray, \"wg\"], capture_output=True, text=True, timeout=20).stdout\n"
            + "    priv = re.search(r\"Private\\s*Key:\\s*(\\S+)\", out, re.I)\n"
            + "    pub = re.search(r\"(?:Public\\s*Key|Password)[^:]*:\\s*(\\S+)\", out, re.I)\n"
            + "    if not priv or not pub:\n"
            + "        return None\n"
            + "    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec=\"milliseconds\").replace(\"+00:00\", \"Z\")\n"
            + "    body = json.dumps({\"key\": pub.group(1), \"install_id\": \"\", \"fcm_token\": \"\", \"tos\": now, \"model\": \"PC\",\n"
            + "                       \"serial_number\": \"\", \"os_version\": \"16.0.0\", \"key_type\": \"curve25519\",\n"
            + "                       \"tunnel_type\": \"wireguard\", \"locale\": \"en_US\"}).encode()\n"
            + "    hdr = {\"Content-Type\": \"application/json; charset=UTF-8\", \"User-Agent\": \"__UA__\",\n"
            + "           \"CF-Client-Version\": \"__CV__\", \"Accept-Encoding\": \"identity\"}\n"
            + "    ctx = ssl.create_default_context()\n"
            + "    ctx.maximum_version = ssl.TLSVersion.TLSv1_2\n"
            + "    for host in (\"api.cloudflareclient.com\", \"api.devices.cloudflare.com\"):\n"
            + "        url = \"https://%s/__API__/reg\" % host\n"
            + "        try:\n"
            + "            req = urllib.request.Request(url, data=body, headers=hdr, method=\"POST\")\n"
            + "            r = json.loads(urllib.request.urlopen(req, timeout=15, context=ctx).read(1 << 16).decode())\n"
            + "            r = r.get(\"result\", r)\n"
            + "            c = r.get(\"config\") or {}\n"
            + "            a = (c.get(\"interface\") or {}).get(\"addresses\") or {}\n"
            + "            acc = {\"private_key\": priv.group(1), \"peer\": ((c.get(\"peers\") or [{}])[0] or {}).get(\"public_key\", \"\"),\n"
            + "                   \"v4\": a.get(\"v4\", \"\"), \"v6\": a.get(\"v6\", \"\")}\n"
            + "            if not (r.get(\"id\") and r.get(\"token\") and acc[\"peer\"] and acc[\"v4\"]):\n"
            + "                continue\n"
            + "            if not (r.get(\"warp_enabled\") or (r.get(\"account\") or {}).get(\"warp_enabled\")):\n"
            + "                h2 = dict(hdr, Authorization=\"Bearer \" + r[\"token\"])\n"
            + "                req = urllib.request.Request(url + \"/\" + r[\"id\"], data=b'{\"warp_enabled\": true}', headers=h2,\n"
            + "                                             method=\"PATCH\")\n"
            + "                urllib.request.urlopen(req, timeout=15, context=ctx).read()\n"
            + "            return acc\n"
            + "        except Exception:\n"
            + "            continue\n"
            + "    return None\n"
            + "\n"
            + "def test(acc):\n"
            + "    s = socket.socket(); s.bind((\"127.0.0.1\", 0)); port = s.getsockname()[1]; s.close()\n"
            + "    path = \"/tmp/pult-warp-test.json\"\n"
            + "    json.dump({\"log\": {\"loglevel\": \"none\"},\n"
            + "               \"inbounds\": [{\"listen\": \"127.0.0.1\", \"port\": port, \"protocol\": \"socks\", \"settings\": {\"udp\": False}}],\n"
            + "               \"outbounds\": [outbound(acc)]}, open(path, \"w\"))\n"
            + "    p = subprocess.Popen([xray, \"run\", \"-c\", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            + "    ip = \"\"\n"
            + "    try:\n"
            + "        for _ in range(6):\n"
            + "            time.sleep(3)\n"
            + "            r = subprocess.run([\"curl\", \"-s\", \"--max-time\", \"8\", \"--socks5-hostname\", \"127.0.0.1:%d\" % port,\n"
            + "                                \"https://1.1.1.1/cdn-cgi/trace\"], capture_output=True, text=True)\n"
            + "            if re.search(r\"^warp=(on|plus)\\s*$\", r.stdout, re.M):\n"
            + "                m = re.search(r\"^ip=(\\S+)\", r.stdout, re.M)\n"
            + "                ip = m.group(1) if m else \"?\"\n"
            + "                break\n"
            + "    finally:\n"
            + "        p.terminate()\n"
            + "        try:\n"
            + "            p.wait(5)\n"
            + "        except Exception:\n"
            + "            p.kill()\n"
            + "        os.remove(path)\n"
            + "    return ip\n"
            + "\n"
            + "cfg = json.load(open(cfg_path))\n"
            + "if action == \"on\" and os.path.isfile(acc_path) and any(o.get(\"tag\") == TAG for o in cfg.get(\"outbounds\", [])):\n"
            + "    print(\"SAME:\")\n"
            + "    sys.exit(0)\n"
            + "drop(cfg)\n"
            + "ip = \"\"\n"
            + "if action == \"on\":\n"
            + "    acc = None\n"
            + "    if os.path.isfile(acc_path):\n"
            + "        try:\n"
            + "            acc = json.load(open(acc_path))\n"
            + "        except Exception:\n"
            + "            acc = None\n"
            + "    if not acc or not test(acc):\n"
            + "        acc = register()\n"
            + "        if not acc:\n"
            + "            print(\"ERR:warpreg\"); sys.exit(0)\n"
            + "        fd = os.open(acc_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n"
            + "        with os.fdopen(fd, \"w\") as f:\n"
            + "            json.dump(acc, f)\n"
            + "    ip = test(acc)\n"
            + "    if not ip:\n"
            + "        print(\"ERR:warptest\"); sys.exit(0)\n"
            + "    cfg.setdefault(\"outbounds\", []).append(outbound(acc))\n"
            + "    cfg[\"routing\"][\"rules\"].append({\"type\": \"field\", \"network\": \"tcp,udp\", \"outboundTag\": TAG})\n"
            + "json.dump(cfg, open(cfg_path[:-5] + \".new.json\", \"w\"), indent=1)\n"
            + "print(\"OK:\" + ip)\n"
            + "PY\n"
            + ")\n"
            + "case \"$OUT\" in\n"
            + "  SAME:*) echo \"PULT_RESULT:on|\"; exit 0 ;;\n"
            + "  ERR:*) rm -f \"$NEWCFG\"; fail \"${OUT#ERR:}\" ;;\n"
            + "  OK:*) ;;\n"
            + "  *) rm -f \"$NEWCFG\"; fail python ;;\n"
            + "esac\n"
            + "say warpapply\n"
            + "cp \"$CFG\" \"$CFG.bak-warp\"\n"
            + "if ! $XRAY run -test -c \"$NEWCFG\" >/dev/null 2>&1; then\n"
            + "  $XRAY run -test -c \"$NEWCFG\" 2>&1 | grep -iv \"key\" | tail -3 >&2; rm -f \"$NEWCFG\"; fail warpapply\n"
            + "fi\n"
            + "mv \"$NEWCFG\" \"$CFG\"\n"
            + "systemctl restart xray >/dev/null 2>&1\n"
            + "sleep 2\n"
            + "if ! systemctl is-active --quiet xray; then\n"
            + "  journalctl -u xray -n 6 --no-pager 2>/dev/null | grep -iv \"key\" | tail -4 >&2\n"
            + "  cp \"$CFG.bak-warp\" \"$CFG\"; systemctl restart xray >/dev/null 2>&1; fail warpapply\n"
            + "fi\n"
            + "echo \"PULT_BACKUP:$(gzip -c \"$CFG\" 2>/dev/null | base64 -w0 2>/dev/null)\"\n"
            + "echo \"PULT_RESULT:$ACTION|${OUT#OK:}\"\n";

    public static String warpExitScript(boolean on) {
        return WARP_EXIT_SCRIPT.replace("__ACTION__", on ? "on" : "off").replace("__TAG__", WARP_TAG)
                .replace("__ENDPOINT__", "162.159.192.1:2408").replace("__API__", Warp.API_VERSION)
                .replace("__CV__", Warp.CLIENT_VERSION).replace("__UA__", Warp.USER_AGENT);
    }

    /** «on|адрес» / «off|» → включён ли выход через WARP. */
    public static boolean parseWarpExit(String result) throws VpsError {
        String r = result == null ? "" : result.trim();
        String act = r.contains("|") ? r.substring(0, r.indexOf('|')) : r;
        if (!act.equals("on") && !act.equals("off")) {
            throw new VpsError(Text.t("сервер ответил непонятно", "the server answered something unclear"));
        }
        return act.equals("on");
    }

    public static String panelScript(String action) throws VpsError {
        if ("update".equals(action)) {
            return UPDATE_SCRIPT;
        }
        if ("restart".equals(action)) {
            return RESTART_SCRIPT;
        }
        if ("reboot".equals(action)) {
            return REBOOT_SCRIPT;
        }
        throw new VpsError(Text.t("неизвестное действие", "unknown action"));
    }

    /** «старая|новая» версия Xray после обновления. */
    public static String[] parseUpdate(String result) throws VpsError {
        String[] p = result.split("\\|", -1);
        String rx = "[0-9]{1,4}(\\.[0-9]{1,4}){1,3}";
        if ((p.length != 2 && p.length != 3) || !(p[0].matches(rx) || "?".equals(p[0])) || !(p[1].matches(rx) || "?".equals(p[1]))) {
            throw new VpsError(Text.t("сервер прислал непонятный ответ", "the server sent an unclear answer"));
        }
        return new String[]{p[0], p[1], p.length == 3 ? ipv6Of(p[2]) : ""}; // 1.38.3: третье — IPv6 сервера
    }

    /** IPv6 из ответа сервера — только публичный (2000::/3), как прислал сервер, строчными; иначе "" (как vps.ipv6_of). */
    public static String ipv6Of(String text) {
        String t = text == null ? "" : text.trim().toLowerCase(java.util.Locale.ROOT);
        if (!t.matches("[0-9a-f:]{2,39}") || !t.contains(":")) {
            return "";
        }
        try {
            byte[] b = java.net.InetAddress.getByName("[" + t + "]").getAddress(); // литерал: без запроса DNS
            if (b.length != 16 || (b[0] & 0xE0) != 0x20) {
                return "";
            }
        } catch (Exception e) {
            return "";
        }
        return t;
    }

    public static final String V6_MARK = " · IPv6";

    /** Запасные ссылки «· IPv6»: те же ключи, вместо IPv4 — IPv6 (основной вход, TCP и XHTTP), как vps.v6_links. */
    public static List<String> v6Links(List<String> links, String host, String ip6) {
        List<String> out = new ArrayList<String>();
        String v6 = ipv6Of(ip6);
        if (v6.isEmpty() || host.contains(":")) {
            return out;
        }
        for (String link : links) {
            int hash = link.indexOf('#');
            String head = hash < 0 ? link : link.substring(0, hash);
            String frag = hash < 0 ? "" : link.substring(hash + 1);
            for (int port : new int[]{PORT_TCP, PORT_XHTTP}) {
                String from = "@" + host + ":" + port + "?";
                if (head.contains(from)) {
                    out.add(head.replace(from, "@[" + v6 + "]:" + port + "?") + "#" + Text.quote(Text.unquote(frag) + V6_MARK));
                    break;
                }
            }
        }
        return out;
    }

    public static String statusScript() {
        return STATUS_SCRIPT.replace("__PORT_TCP__", String.valueOf(PORT_TCP)).replace("__PORT_XHTTP__", String.valueOf(PORT_XHTTP));
    }

    public static String friendScript(String action, String uuid) throws VpsError {
        if (!("add".equals(action) || "remove".equals(action)) || ("remove".equals(action) && (uuid == null
                || !uuid.matches("[0-9a-fA-F-]{36}")))) {
            throw new VpsError(Text.t("неизвестное действие", "unknown action"));
        }
        return FRIEND_SCRIPT.replace("__ACTION__", action).replace("__UUID__", "remove".equals(action) ? uuid : "");
    }

    /** Строка состояния сервера → понятные поля (все значения проверяются). */
    public static java.util.Map<String, Object> parseStatus(String result) throws VpsError {
        String[] p = result.split("\\|", -1);
        if (p.length != 9 && p.length != 10) { // 10-е поле (версия Xray) — с 1.35.1; старый ответ тоже понятен
            throw new VpsError(Text.t("сервер прислал непонятный ответ", "the server sent an unclear answer"));
        }
        String ver = p.length == 10 && p[9].matches("[0-9]{1,4}(\\.[0-9]{1,4}){1,3}") ? p[9] : "";
        return Json.obj("uptime_s", num(p[0]), "load", clean(p[1]), "mem_mb", clean(p[2]), "disk", clean(p[3]),
                "rx", num(p[4]), "tx", num(p[5]), "xray", clean(p[6]), "conns", num(p[7]), "clients", num(p[8]),
                "version", ver);
    }

    private static long num(String v) {
        if (!v.matches("[0-9]{1,18}")) {
            return 0L;
        }
        return Long.parseLong(v);
    }

    private static String clean(String v) {
        String c = v.replaceAll("[^0-9A-Za-z./ ,:-]", "");
        return c.length() > 40 ? c.substring(0, 40) : c;
    }

    /** {host, port, user} после проверки. */
    public static Object[] checkInput(String host, String port, String user) throws VpsError {
        String h = host == null ? "" : host.trim();
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        String u = user == null || user.trim().isEmpty() ? "root" : user.trim();
        int p;
        try {
            p = port == null || port.trim().isEmpty() ? 22 : Integer.parseInt(port.trim());
        } catch (NumberFormatException e) {
            throw new VpsError(Text.t("Порт SSH — это число, обычно 22.", "The SSH port is a number, usually 22."));
        }
        if (!(h.matches("[A-Za-z0-9.\\-]{1,253}") || h.matches("[0-9A-Fa-f:]{2,39}")) || p < 1 || p > 65535) {
            throw new VpsError(Text.t("Впиши адрес сервера (IP из письма хостинга), например 203.0.113.10.",
                    "Enter the server address (the IP from the hosting email), for example 203.0.113.10."));
        }
        if (!u.matches("[a-z_][a-z0-9_\\-]{0,31}")) {
            throw new VpsError(Text.t("Неверное имя пользователя — обычно это root.", "Invalid user name — usually root."));
        }
        return new Object[]{h, p, u};
    }

    /** Разбор вывода скрипта по строкам. */
    public static final class Progress {
        public String step = "";
        public String error = "";
        public String result = "";

        /** true — шаг сменился. */
        public boolean feed(String line) {
            String l = line.trim();
            if (l.startsWith("PULT_STEP:")) {
                String s = l.substring(10);
                boolean changed = !s.equals(step);
                step = s;
                return changed;
            }
            if (l.startsWith("PULT_ERROR:")) {
                error = l.substring(11);
            } else if (l.startsWith("PULT_RESULT:")) {
                result = l.substring(12);
            }
            return false;
        }
    }

    /** Ссылки на свой сервер. Значения из ответа сервера проверяются по строгим шаблонам. */
    public static List<String> makeLinks(String host, String result, String name) throws VpsError {
        return makeLinks(host, result, name, SNI);
    }

    public static List<String> makeLinks(String host, String result, String name, String sni) throws VpsError {
        String[] parts = result.split("\\|", -1);
        if (parts.length != 4 && parts.length != 5) { // 1.38.3: пятое поле — IPv6 сервера
            throw new VpsError(Text.t("сервер прислал непонятный ответ", "the server sent an unclear answer"));
        }
        String uuid = parts[0];
        String pub = parts[1];
        String sid = parts[2];
        String path = parts[3];
        if (!uuid.matches("[0-9a-fA-F-]{36}") || !pub.matches("[A-Za-z0-9_\\-]{40,50}") || !sid.matches("[0-9a-f]{2,16}")
                || !path.matches("[0-9a-f]{4,32}")) {
            throw new VpsError(Text.t("сервер прислал непонятный ответ", "the server sent an unclear answer"));
        }
        String hp = host.contains(":") ? "[" + host + "]" : host;
        String common = "security=reality&pbk=" + pub + "&fp=chrome&sni=" + sni + "&sid=" + sid;
        List<String> links = new ArrayList<String>();
        links.add("vless://" + uuid + "@" + hp + ":" + PORT_TCP + "?type=tcp&" + common + "&flow=xtls-rprx-vision#"
                + Text.quote(name));
        links.add("vless://" + uuid + "@" + hp + ":" + PORT_XHTTP + "?type=xhttp&path=%2F" + path + "&" + common + "#"
                + Text.quote(name + " · XHTTP"));
        links.addAll(v6Links(new ArrayList<String>(links), host, parts.length == 5 ? parts[4] : ""));
        return links;
    }

    // ---------- мост через российский сервер (как pult/vps.py, 1.23) ----------

    public static final String RU_SNI = "vk.com";
    public static final String BRIDGE_NAME = "Мост (белые списки)";
    static final String RX_UUID = "[0-9a-fA-F-]{36}", RX_PUB = "[A-Za-z0-9_\\-]{40,50}", RX_SID = "[0-9a-f]{0,16}",
            RX_HOST = "[A-Za-z0-9.\\-]{1,253}|[0-9A-Fa-f:]{2,39}", RX_SNI = "[a-z0-9.\\-]{3,100}";

    /** Ссылка основного сервера (VLESS + Reality) → куда мосту передавать трафик. Всё проверяется по шаблонам. */
    public static java.util.Map<String, Object> parseForward(String link) throws VpsError {
        VpsError bad = new VpsError(Text.t("у основного сервера нет подходящего входа (нужен VLESS + Reality, как делает мастер)",
                "the main server has no suitable entry (VLESS + Reality is needed, as the wizard makes)"));
        String l = link == null ? "" : link.trim();
        if (!l.startsWith("vless://")) {
            throw bad;
        }
        l = l.substring(8);
        int hash = l.indexOf('#');
        if (hash >= 0) {
            l = l.substring(0, hash);
        }
        String query = "";
        int q = l.indexOf('?');
        if (q >= 0) {
            query = l.substring(q + 1);
            l = l.substring(0, q);
        }
        int at = l.lastIndexOf('@');
        if (at < 0) {
            throw bad;
        }
        String uuid = Text.unquote(l.substring(0, at)), hp = l.substring(at + 1);
        String host;
        int port = PORT_TCP;
        if (hp.startsWith("[")) {
            int end = hp.indexOf(']');
            if (end < 0) {
                throw bad;
            }
            host = hp.substring(1, end);
            if (hp.length() > end + 1 && hp.charAt(end + 1) == ':') {
                port = parsePort(hp.substring(end + 2), bad);
            }
        } else {
            int c = hp.lastIndexOf(':');
            host = c >= 0 ? hp.substring(0, c) : hp;
            if (c >= 0) {
                port = parsePort(hp.substring(c + 1), bad);
            }
        }
        java.util.Map<String, String> qs = new java.util.LinkedHashMap<String, String>();
        for (String kv : query.split("&")) {
            int eq = kv.indexOf('=');
            if (eq > 0 && !qs.containsKey(kv.substring(0, eq))) {
                qs.put(kv.substring(0, eq), Text.unquote(kv.substring(eq + 1)));
            }
        }
        String type = qs.containsKey("type") ? qs.get("type") : "tcp";
        String pbk = str(qs, "pbk"), sid = str(qs, "sid"), sni = str(qs, "sni"), flow = str(qs, "flow");
        host = host.toLowerCase(java.util.Locale.ROOT);
        if (!"reality".equals(qs.get("security")) || !"tcp".equals(type) || !host.matches(RX_HOST) || !uuid.matches(RX_UUID)
                || !pbk.matches(RX_PUB) || !sid.matches(RX_SID) || !sni.matches(RX_SNI)
                || !(flow.isEmpty() || "xtls-rprx-vision".equals(flow))) {
            throw bad;
        }
        java.util.Map<String, Object> fwd = new java.util.LinkedHashMap<String, Object>();
        fwd.put("address", host);
        fwd.put("port", (long) port);
        fwd.put("uuid", uuid);
        fwd.put("pbk", pbk);
        fwd.put("sid", sid);
        fwd.put("sni", sni);
        fwd.put("flow", flow);
        return fwd;
    }

    private static String str(java.util.Map<String, String> m, String k) {
        return m.containsKey(k) ? m.get(k) : "";
    }

    private static int parsePort(String v, VpsError bad) throws VpsError {
        if (!v.matches("[0-9]{1,5}") || Integer.parseInt(v) < 1 || Integer.parseInt(v) > 65535) {
            throw bad;
        }
        return Integer.parseInt(v);
    }

    /** 1.36, как parse_forward_proto на ПК: ссылка своего протокола основного сервера (QUIC или HTTPS) → выход моста
     * (упорядоченный — как на ПК; без знаков, которые оболочка поймёт по-своему). */
    public static java.util.Map<String, Object> parseForwardProto(String link) throws VpsError {
        VpsError bad = new VpsError(Text.t("у основного сервера нет подходящего варианта своего протокола (нужен QUIC или HTTPS)",
                "the main server has no suitable own protocol variant (QUIC or HTTPS is needed)"));
        Server srv;
        try {
            srv = Links.parseLink(link == null ? "" : link);
        } catch (RuntimeException e) {
            srv = null;
        }
        String kind = srv == null ? "" : Dialect.kind(srv);
        String addr = srv == null || srv.address == null ? "" : srv.address.replace("[", "").replace("]", "");
        if (!("quic".equals(kind) || "https".equals(kind)) || !addr.matches(RX_HOST)) {
            throw bad;
        }
        java.util.Map<String, Object> ob = new java.util.LinkedHashMap<String, Object>(srv.outbound);
        ob.put("tag", "abroad");
        String text = Json.canonical(ob);
        if (text.contains("$") || text.contains("`") || text.contains("\\") || text.contains("\nJSON")) {
            throw bad;
        }
        return Json.obj("outbound", Json.parse(text), "kind", kind, "address", srv.address);
    }

    /** Настройки Xray моста — как bridge_config в pult/vps.py (порядок ключей тот же). */
    public static java.util.Map<String, Object> bridgeConfig(String uuid, String priv, String sid, String xpath,
                                                            java.util.Map<String, Object> fwd, String sni) {
        Object abroad;
        if (fwd.get("outbound") != null) { // 1.36: на основной сервер — своим протоколом (QUIC или HTTPS)
            abroad = fwd.get("outbound");
        } else {
            java.util.Map<String, Object> user = Json.obj("id", fwd.get("uuid"), "encryption", "none");
            if (!Json.str(fwd, "flow").isEmpty()) {
                user.put("flow", fwd.get("flow"));
            }
            abroad = Json.obj("tag", "abroad", "protocol", "vless",
                    "settings", Json.obj("vnext", Json.arr(Json.obj("address", fwd.get("address"), "port", fwd.get("port"),
                            "users", Json.arr(user)))),
                    "streamSettings", Json.obj("network", "tcp", "security", "reality",
                            "realitySettings", Json.obj("serverName", fwd.get("sni"), "publicKey", fwd.get("pbk"),
                                    "shortId", fwd.get("sid"), "fingerprint", "chrome")));
        }
        return Json.obj(
                "log", Json.obj("loglevel", "warning"),
                "inbounds", Json.arr(
                        Json.obj("tag", "reality", "listen", "0.0.0.0", "port", (long) PORT_TCP, "protocol", "vless",
                                "settings", Json.obj("clients", Json.arr(Json.obj("id", uuid, "flow", "xtls-rprx-vision")), "decryption", "none"),
                                "streamSettings", Json.obj("network", "tcp", "security", "reality", "realitySettings", reality(sni, priv, sid)),
                                "sniffing", sniff()),
                        Json.obj("tag", "xhttp", "listen", "0.0.0.0", "port", (long) PORT_XHTTP, "protocol", "vless",
                                "settings", Json.obj("clients", Json.arr(Json.obj("id", uuid)), "decryption", "none"),
                                "streamSettings", Json.obj("network", "xhttp", "xhttpSettings", Json.obj("path", "/" + xpath),
                                        "security", "reality", "realitySettings", reality(sni, priv, sid)),
                                "sniffing", sniff())),
                "outbounds", Json.arr(
                        abroad,
                        Json.obj("tag", "direct", "protocol", "freedom"),
                        Json.obj("tag", "block", "protocol", "blackhole")),
                "routing", Json.obj("domainStrategy", "IPIfNonMatch", "rules", Json.arr(
                        Json.obj("type", "field", "ip", Json.arr("geoip:private"), "outboundTag", "block"),
                        Json.obj("type", "field", "domain", Json.arr("domain:ru", "domain:su", "domain:xn--p1ai"), "outboundTag", "direct"),
                        Json.obj("type", "field", "ip", Json.arr("geoip:ru"), "outboundTag", "direct"),
                        Json.obj("type", "field", "network", "tcp,udp", "outboundTag", "abroad"))));
    }

    private static java.util.Map<String, Object> reality(String sni, String priv, String sid) {
        return Json.obj("dest", sni + ":443", "serverNames", Json.arr(sni), "privateKey", priv, "shortIds", Json.arr(sid));
    }

    private static java.util.Map<String, Object> sniff() {
        return Json.obj("enabled", true, "destOverride", Json.arr("http", "tls", "quic"), "routeOnly", true);
    }

    /** Скрипт для российского сервера: тот же, что для основного, но с настройками моста. */
    public static String bridgeScript(java.util.Map<String, Object> fwd, String sni) throws VpsError {
        if (!sni.matches(RX_SNI)) {
            throw new VpsError(Text.t("неверный адрес сайта для маскировки", "bad masking site address"));
        }
        String cfg = Json.write(bridgeConfig("$UUID", "$PRIV", "$SID", "$XPATH", fwd, sni));
        String mark = "cat > /usr/local/etc/xray/config.json <<JSON\n";
        int start = SCRIPT.indexOf(mark) + mark.length();
        int end = SCRIPT.indexOf("\nJSON\n", start);
        String body = SCRIPT.substring(0, start) + cfg + SCRIPT.substring(end);
        return body.replace("__PORT_TCP__", String.valueOf(PORT_TCP)).replace("__PORT_XHTTP__", String.valueOf(PORT_XHTTP))
                .replace("__SNI__", sni).replace("(VLESS + Reality and XHTTP + Reality)", "(bridge: VLESS + Reality → main server)");
    }

    // ---------- AmneziaWG 2.0 на своём сервере и устройства (как pult/vps.py, 1.24) ----------

    public static final String AWG_NET = "10.66.66";
    static final String RX_WGKEY = "[A-Za-z0-9+/]{42,43}=";
    static final String[] AWG_KEYS = {"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"};

    /** Набор маскировки AmneziaWG 2.0 (порядок случайных чисел — как в awg_params, для сверки). */
    public static java.util.Map<String, Object> awgParams(final Warp.Rnd rnd) {
        class R {
            long r(long lo, long hi) {
                return lo + rnd.next((int) (hi - lo + 1));
            }
        }
        R g = new R();
        long jmin = g.r(20, 60);
        long s1 = g.r(15, 150);
        long s2 = g.r(15, 150);
        while (s2 == s1 + 56) {
            s2 = g.r(15, 150);
        }
        String[] hs = new String[4];
        long lo = g.r(100_000, 10_000_000);
        for (int i = 0; i < 4; i++) {
            long width = g.r(100_000, 50_000_000);
            hs[i] = lo + "-" + (lo + width);
            lo = lo + width + g.r(1_000, 100_000_000);
        }
        int[] order = {0, 1, 2, 3};
        for (int i = 3; i > 0; i--) {
            int j = rnd.next(i + 1);
            int t = order[i];
            order[i] = order[j];
            order[j] = t;
        }
        java.util.Map<String, Object> p = new java.util.LinkedHashMap<String, Object>();
        p.put("Jc", g.r(3, 8));
        p.put("Jmin", jmin);
        p.put("Jmax", jmin + g.r(20, 300));
        p.put("S1", s1);
        p.put("S2", s2);
        p.put("S3", g.r(8, 55));
        p.put("S4", g.r(4, 27));
        for (int i = 0; i < 4; i++) {
            p.put("H" + (i + 1), hs[order[i]]);
        }
        // 1.39.1: AmneziaWG 3.1 — общий ключ шифрования заголовков (как в awg_params)
        byte[] hpk = new byte[32];
        for (int i = 0; i < 32; i++) {
            hpk[i] = (byte) g.r(0, 255);
        }
        p.put("HeaderProtectionKey", java.util.Base64.getEncoder().encodeToString(hpk));
        return p;
    }

    /** Параметры идут в скрипт для сервера — только числа и диапазоны чисел. */
    public static java.util.Map<String, Object> checkAwgParams(java.util.Map<String, Object> p) throws VpsError {
        VpsError bad = new VpsError(Text.t("неверные параметры AmneziaWG", "bad AmneziaWG parameters"));
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<String, Object>();
        for (String k : new String[]{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"}) {
            String v = String.valueOf(p.get(k));
            if (!v.matches("[0-9]{1,4}") || Long.parseLong(v) > 1280) {
                throw bad;
            }
            out.put(k, Long.parseLong(v));
        }
        long[][] rng = new long[4][];
        for (int i = 0; i < 4; i++) {
            String k = "H" + (i + 1);
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("([0-9]{1,10})-([0-9]{1,10})").matcher(String.valueOf(p.get(k)));
            if (!m.matches()) {
                throw bad;
            }
            long a = Long.parseLong(m.group(1)), b = Long.parseLong(m.group(2));
            if (a < 5 || a > b || b > 4294967295L) {
                throw bad;
            }
            out.put(k, a + "-" + b);
            rng[i] = new long[]{a, b};
        }
        Object hpk = p.get("HeaderProtectionKey");
        if (hpk != null && !String.valueOf(hpk).isEmpty()) {
            if (!String.valueOf(hpk).matches(RX_WGKEY)) {
                throw bad;
            }
            out.put("HeaderProtectionKey", String.valueOf(hpk));
        }
        java.util.Arrays.sort(rng, new java.util.Comparator<long[]>() {
            @Override
            public int compare(long[] x, long[] y) {
                return x[0] != y[0] ? Long.compare(x[0], y[0]) : Long.compare(x[1], y[1]);
            }
        });
        for (int i = 0; i < 3; i++) {
            if (rng[i][1] >= rng[i + 1][0]) {
                throw bad;
            }
        }
        if ((Long) out.get("Jmin") > (Long) out.get("Jmax")) {
            throw bad;
        }
        return out;
    }

    static String awgLines(java.util.Map<String, Object> p) throws VpsError {
        java.util.Map<String, Object> c = checkAwgParams(p);
        StringBuilder b = new StringBuilder();
        for (String k : AWG_KEYS) {
            b.append(b.length() == 0 ? "" : "\n").append(k).append(" = ").append(c.get(k));
        }
        if (c.containsKey("HeaderProtectionKey")) {
            b.append("\nHeaderProtectionKey = ").append(c.get("HeaderProtectionKey"));
        }
        return b.toString();
    }

    static final String AWG_SCRIPT = "#!/bin/bash\n"
            + "# VEDOMYJ VPN: installs AmneziaWG 2.0 (kernel module from ppa:amnezia/ppa) next to Xray.\n"
            + "LOG=/var/log/vedomyj-awg.log\n"
            + "say()  { echo \"PULT_STEP:$1\"; echo \"== $1\" >> \"$LOG\"; }\n"
            + "fail() { tail -n 25 \"$LOG\" 2>/dev/null | sed 's/^/PULT_LOG:/'; echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || { echo \"PULT_ERROR:root\"; exit 1; }\n"
            + ": > \"$LOG\"\n"
            + ". /etc/os-release 2>/dev/null\n"
            + "[ \"$ID\" = \"ubuntu\" ] || fail awg_os\n"
            + "export DEBIAN_FRONTEND=noninteractive\n"
            + "APT=\"apt-get -y -q -o DPkg::Lock::Timeout=300 -o Acquire::Retries=5\"\n"
            + "# the Amnezia repository (Launchpad) sometimes answers 503 for a minute: retry the download, not a failed build\n"
            + "apt_try() {\n"
            + "  for i in 1 2 3; do\n"
            + "    $APT install \"$@\" >> \"$LOG\" 2>&1 && return 0\n"
            + "    tail -n 20 \"$LOG\" | grep -qE 'Failed to fetch|Unable to fetch|Temporary failure|Could not connect|50[0-9] ' || return 1\n"
            + "    sleep 20\n"
            + "  done\n"
            + "  return 1\n"
            + "}\n"
            + "say packages\n"
            + "$APT update >> \"$LOG\" 2>&1\n"
            + "$APT install software-properties-common gnupg iptables >> \"$LOG\" 2>&1 || fail awg_install\n"
            + "$APT install python3-launchpadlib >> \"$LOG\" 2>&1 || true\n"
            + "$APT install \"linux-headers-$(uname -r)\" >> \"$LOG\" 2>&1 || true\n"
            + "say awg\n"
            + "add-apt-repository -y ppa:amnezia/ppa >> \"$LOG\" 2>&1 || fail awg_repo\n"
            + "$APT update >> \"$LOG\" 2>&1\n"
            + "# a new Ubuntu with no Amnezia packages yet: use the packages built for 24.04 (noble)\n"
            + "if ! apt-cache policy amneziawg-tools 2>/dev/null | grep -q 'Candidate: [0-9]'; then\n"
            + "  echo \"== no packages for $VERSION_CODENAME, using noble\" >> \"$LOG\"\n"
            + "  for f in /etc/apt/sources.list.d/amnezia-ubuntu-ppa*; do\n"
            + "    [ -f \"$f\" ] && sed -i -E \"s/^(Suites:[[:space:]]*)$VERSION_CODENAME\\$/\\1noble/; s#(ppa\\.launchpadcontent\\.net/amnezia/ppa/ubuntu/?[[:space:]]+)$VERSION_CODENAME([[:space:]])#\\1noble\\2#\" \"$f\"\n"
            + "  done\n"
            + "  $APT update >> \"$LOG\" 2>&1\n"
            + "fi\n"
            + "apt_try amneziawg-tools || fail awg_install\n"
            + "command -v awg >/dev/null 2>&1 || fail awg_install\n"
            + "apt_try amneziawg || { tail -n 20 \"$LOG\" | grep -qE 'Failed to fetch|Unable to fetch|50[0-9] ' && fail awg_install; fail awg_build; }\n"
            + "modprobe amneziawg >> \"$LOG\" 2>&1 || fail awg_module\n"
            + "say keys\n"
            + "umask 077\n"
            + "mkdir -p /etc/amnezia/amneziawg\n"
            + "SPRIV=$(awg genkey)\n"
            + "SPUB=$(echo \"$SPRIV\" | awg pubkey)\n"
            + "[ -n \"$SPUB\" ] || fail keys\n"
            + "IFACE=$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')\n"
            + "[ -n \"$IFACE\" ] || IFACE=eth0\n"
            + "say config\n"
            + "systemctl stop awg-quick@awg0 >/dev/null 2>&1 || true\n"
            + "cat > /etc/amnezia/amneziawg/awg0.conf <<CONF\n"
            + "[Interface]\n"
            + "PrivateKey = $SPRIV\n"
            + "Address = __NET__.1/24\n"
            + "ListenPort = __PORT__\n"
            + "__PARAMS__\n"
            + "PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -s __NET__.0/24 -o $IFACE -j MASQUERADE; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT\n"
            + "PostDown = iptables -t nat -D POSTROUTING -s __NET__.0/24 -o $IFACE -j MASQUERADE; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT\n"
            + "\n"
            + "[Peer]\n"
            + "PublicKey = __CPUB__\n"
            + "AllowedIPs = __NET__.2/32\n"
            + "CONF\n"
            + "say tune\n"
            + "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then\n"
            + "  ufw allow __PORT__/udp >/dev/null 2>&1\n"
            + "fi\n"
            + "if command -v firewall-cmd >/dev/null 2>&1; then\n"
            + "  firewall-cmd --permanent --add-port=__PORT__/udp >/dev/null 2>&1; firewall-cmd --reload >/dev/null 2>&1 || true\n"
            + "fi\n"
            + "say start\n"
            + "systemctl enable awg-quick@awg0 >/dev/null 2>&1 || true\n"
            + "systemctl restart awg-quick@awg0 >/dev/null 2>&1\n"
            + "sleep 2\n"
            + "# AmneziaWG 3.1 (header protection) needs tools and module 3.1; an older server falls back to 2.0 by itself\n"
            + "GEN=2\n"
            + "if grep -q '^HeaderProtectionKey' /etc/amnezia/amneziawg/awg0.conf; then\n"
            + "  if awg show awg0 >/dev/null 2>&1 && awg showconf awg0 2>/dev/null | grep -q '^HeaderProtectionKey'; then\n"
            + "    GEN=3\n"
            + "  else\n"
            + "    echo \"== AmneziaWG 3.1 is not supported here, falling back to 2.0\" >> \"$LOG\"\n"
            + "    sed -i '/^HeaderProtectionKey/d' /etc/amnezia/amneziawg/awg0.conf\n"
            + "    systemctl restart awg-quick@awg0 >/dev/null 2>&1\n"
            + "    sleep 2\n"
            + "  fi\n"
            + "fi\n"
            + "awg show awg0 >/dev/null 2>&1 || fail awg_service\n"
            + "echo \"PULT_RESULT:$SPUB|__PORT__|2|$GEN\"\n";

    static final String AWG_PEER_SCRIPT = "#!/bin/bash\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "echo \"PULT_STEP:peer\"\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "CONF=/etc/amnezia/amneziawg/awg0.conf\n"
            + "[ -f \"$CONF\" ] && command -v awg >/dev/null 2>&1 || fail noawg\n"
            + "N=\"\"\n"
            + "for i in $(seq 3 250); do\n"
            + "  grep -q \"__NET__.$i/32\" \"$CONF\" || { N=$i; break; }\n"
            + "done\n"
            + "[ -n \"$N\" ] || fail awg_full\n"
            + "printf '\\n[Peer]\\nPublicKey = %s\\nAllowedIPs = __NET__.%s/32\\n' \"__CPUB__\" \"$N\" >> \"$CONF\"\n"
            + "awg set awg0 peer \"__CPUB__\" allowed-ips \"__NET__.$N/32\" >/dev/null 2>&1 || fail awg_service\n"
            + "SPUB=$(awg show awg0 public-key)\n"
            + "PORT=$(awg show awg0 listen-port)\n"
            + "echo \"PULT_RESULT:$SPUB|$PORT|$N\"\n";

    public static String awgScript(String clientPub, int port, java.util.Map<String, Object> params) throws VpsError {
        if (clientPub == null || !clientPub.matches(RX_WGKEY) || port < 1024 || port > 65535) {
            throw new VpsError(Text.t("неверный ключ или порт AmneziaWG", "bad AmneziaWG key or port"));
        }
        return AWG_SCRIPT.replace("__PARAMS__", awgLines(params)).replace("__CPUB__", clientPub)
                .replace("__PORT__", String.valueOf(port)).replace("__NET__", AWG_NET);
    }

    public static String awgPeerScript(String clientPub) throws VpsError {
        if (clientPub == null || !clientPub.matches(RX_WGKEY)) {
            throw new VpsError(Text.t("неверный ключ AmneziaWG", "bad AmneziaWG key"));
        }
        return AWG_PEER_SCRIPT.replace("__CPUB__", clientPub).replace("__NET__", AWG_NET);
    }

    /** «ключ сервера|порт[|номер устройства]» → {ключ, порт, номер}. */
    public static Object[] parseAwgResult(String result) throws VpsError {
        VpsError bad = new VpsError(Text.t("сервер прислал непонятный ответ", "the server sent an unclear answer"));
        String[] parts = (result == null ? "" : result).split("\\|", -1);
        if (parts.length < 2 || parts.length > 4 || !parts[0].matches(RX_WGKEY) || !parts[1].matches("[0-9]{4,5}")
                || (parts.length >= 3 && !parts[2].matches("[0-9]{1,3}"))
                || (parts.length == 4 && !parts[3].equals("2") && !parts[3].equals("3"))) {
            throw bad;
        }
        int port = Integer.parseInt(parts[1]);
        int n = parts.length >= 3 ? Integer.parseInt(parts[2]) : 2;
        if (port < 1024 || port > 65535 || n < 2 || n > 250) {
            throw bad;
        }
        return new Object[]{parts[0], port, n};
    }

    /** 1.39.1: какой AmneziaWG встал на сервер — 3 (3.1) или 2. */
    public static int awgResultGen(String result) {
        String[] parts = (result == null ? "" : result).split("\\|", -1);
        return parts.length == 4 && parts[3].equals("3") ? 3 : 2;
    }

    public static String awgClientConf(String host, int port, String serverPub, String clientPriv, int n,
                                       java.util.Map<String, Object> params, String i1) throws VpsError {
        String hp = host.contains(":") ? "[" + host + "]" : host;
        StringBuilder b = new StringBuilder();
        b.append("[Interface]\nPrivateKey = ").append(clientPriv).append("\nAddress = ").append(AWG_NET).append('.').append(n)
                .append("/32\nDNS = 1.1.1.1, 1.0.0.1\n").append(awgLines(params)).append('\n');
        if (i1 != null && !i1.isEmpty()) {
            b.append("I1 = ").append(i1).append('\n');
        }
        b.append("\n[Peer]\nPublicKey = ").append(serverPub).append("\nEndpoint = ").append(hp).append(':').append(port)
                .append("\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n");
        return b.toString();
    }

    // ---------- DNS-туннель через свой домен (Xray XDNS) — эксперимент 1.25, как pult/vps.py ----------
    // На сервере — отдельная служба Xray на UDP 5300, внешний UDP 53 перенаправляется на неё; основной Xray не трогается.

    public static final int XDNS_PORT = 5300;
    static final int XDNS_SERVER_MTU = 900;
    public static final List<String> XDNS_RESOLVERS = java.util.Arrays.asList("77.88.8.8:53", "77.88.8.1:53");
    public static final String XDNS_NAME = "DNS-туннель";
    static final String RX_DOMAIN = "(?=.{4,60}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]";
    static final String RX_SECRET = "[A-Za-z0-9_-]{16,64}", RX_IFACE = "[A-Za-z0-9_.@-]{1,15}";
    /** VLESS Encryption (открытая часть): ядра с 26.7.11 не пускают VLESS без TLS к публичным адресам. */
    static final String RX_VLESSENC = "mlkem768x25519plus\\.[A-Za-z0-9_.-]{20,300}";

    /** Домен туннеля (например t.example.ru): 4–60 знаков, хотя бы 3 части — нужен отдельный поддомен. */
    public static String checkDomain(String domain) throws VpsError {
        String d = (domain == null ? "" : domain).trim().toLowerCase(java.util.Locale.ROOT).replaceAll("\\.+$", "");
        boolean ascii = true;
        for (int i = 0; i < d.length(); i++) {
            ascii &= d.charAt(i) < 128;
        }
        if (!ascii) {
            try {
                d = java.net.IDN.toASCII(d);
            } catch (IllegalArgumentException e) {
                throw new VpsError(Text.t("в имени домена недопустимые знаки", "the domain name has characters that aren't allowed"));
            }
        }
        int dots = d.length() - d.replace(".", "").length();
        if (!d.matches(RX_DOMAIN) || dots < 2) {
            throw new VpsError(Text.t("нужен поддомен своего домена, например t.example.ru",
                    "a subdomain of your domain is needed, for example t.example.com"));
        }
        return d;
    }

    public static String xdnsPassword() {
        java.security.SecureRandom r = new java.security.SecureRandom();
        byte[] b = new byte[18];
        r.nextBytes(b);
        return "abcdefghjkmnpqrstuvwxyz".charAt(r.nextInt(23))
                + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Настройки отдельной службы Xray DNS-туннеля — как xdns_server_config (порядок ключей тот же). */
    public static java.util.Map<String, Object> xdnsServerConfig(String domain, String uuid, String password) {
        return xdnsServerConfig(domain, uuid, password, "__DEC__");
    }

    /** Ключ VLESS Encryption создаёт сам сервер (xray vlessenc): в скрипте здесь метка __DEC__. */
    public static java.util.Map<String, Object> xdnsServerConfig(String domain, String uuid, String password, String decryption) {
        return Json.obj(
                "log", Json.obj("loglevel", "warning"),
                "inbounds", Json.arr(Json.obj("tag", "xdns", "listen", "0.0.0.0", "port", XDNS_PORT, "protocol", "vless",
                        "settings", Json.obj("clients", Json.arr(Json.obj("id", uuid)), "decryption", decryption),
                        "streamSettings", Json.obj("network", "kcp", "kcpSettings", Json.obj(
                                "mtu", XDNS_SERVER_MTU, "tti", 200, "uplinkCapacity", 4, "downlinkCapacity", 1,
                                "congestion", true, "readBufferSize", 2, "writeBufferSize", 2),
                                "finalmask", Links.xdnsMask(domain, password, null)))),
                "outbounds", Json.arr(Json.obj("tag", "direct", "protocol", "freedom"), Json.obj("tag", "block", "protocol", "blackhole")),
                "routing", Json.obj("rules", Json.arr(Json.obj("type", "field", "ip", Json.arr("geoip:private"), "outboundTag", "block"))));
    }

    static final String XDNS_SCRIPT = "#!/bin/bash\n"
            + "# VEDOMYJ VPN: DNS tunnel (Xray XDNS) as a separate small Xray service; the main Xray is not touched.\n"
            + "say()  { echo \"PULT_STEP:$1\"; }\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "X=/usr/local/bin/xray\n"
            + "NEED=__XDNS_MIN__\n"
            + "newer() { [ -n \"$1\" ] && [ \"$(printf '%s\\n%s\\n' \"$NEED\" \"$1\" | sort -V | head -n1)\" = \"$NEED\" ]; }\n"
            + "say xdns\n"
            + "export DEBIAN_FRONTEND=noninteractive\n"
            + "HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')\n"
            + "if ! newer \"$HAVE\"; then\n"
            + "  command -v curl >/dev/null 2>&1 || fail xdns_xray\n"
            + "  XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh\n"
            + "  bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install >/tmp/pult-xray-install.log 2>&1 \\\n"
            + "    || bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1 || fail xdns_xray\n"
            + "  HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')\n"
            + "  newer \"$HAVE\" || fail xdns_xray\n"
            + "fi\n"
            + "if ! command -v iptables >/dev/null 2>&1; then\n"
            + "  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq iptables >/dev/null 2>&1\n"
            + "  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q iptables >/dev/null 2>&1\n"
            + "  elif command -v yum >/dev/null 2>&1; then yum install -y -q iptables >/dev/null 2>&1; fi\n"
            + "  command -v iptables >/dev/null 2>&1 || fail xdns_fw\n"
            + "fi\n"
            + "systemctl stop vedomyj-xdns >/dev/null 2>&1 || true\n"
            + "# someone else's DNS server on a public address: redirecting port 53 would break it\n"
            + "ss -Hlun 2>/dev/null | awk '{print $4}' | grep -E ':53$' | grep -vE '^(127\\.|\\[::1\\]|\\[?::ffff:127\\.)' | grep -q . && fail xdns_dns53\n"
            + "ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE ':__PORT__$' && fail xdns_port\n"
            + "G=nogroup; getent group nogroup >/dev/null 2>&1 || G=nobody\n"
            + "# VLESS Encryption key (X25519 authentication, the short one): the private part stays here\n"
            + "VE=$($X vlessenc 2>/dev/null)\n"
            + "ENCS=$(printf '%s\\n' \"$VE\" | grep -o '\"encryption\": *\"[^\"]*\"' | sed 's/.*\"\\([^\"]*\\)\"$/\\1/')\n"
            + "DECS=$(printf '%s\\n' \"$VE\" | grep -o '\"decryption\": *\"[^\"]*\"' | sed 's/.*\"\\([^\"]*\\)\"$/\\1/')\n"
            + "ENC=\"\"; DEC=\"\"; i=0\n"
            + "for e in $ENCS; do\n"
            + "  i=$((i+1))\n"
            + "  if [ ${#e} -lt 300 ]; then ENC=$e; DEC=$(printf '%s\\n' \"$DECS\" | sed -n \"${i}p\"); break; fi\n"
            + "done\n"
            + "RX='^mlkem768x25519plus\\.[A-Za-z0-9_.-]{20,300}$'\n"
            + "printf '%s' \"$ENC\" | grep -qE \"$RX\" || fail xdns_keys\n"
            + "printf '%s' \"$DEC\" | grep -qE \"$RX\" || fail xdns_keys\n"
            + "mkdir -p /usr/local/etc/xray-xdns\n"
            + "cat > /usr/local/etc/xray-xdns/config.json <<'JSON'\n"
            + "__CONFIG__\n"
            + "JSON\n"
            + "sed -i \"s|__DEC__|$DEC|\" /usr/local/etc/xray-xdns/config.json\n"
            + "chown root:$G /usr/local/etc/xray-xdns/config.json; chmod 640 /usr/local/etc/xray-xdns/config.json\n"
            + "XRAY_LOCATION_ASSET=/usr/local/share/xray $X run -test -c /usr/local/etc/xray-xdns/config.json >/tmp/pult-xdns-test.log 2>&1 || fail xdns_config\n"
            + "cat > /usr/local/sbin/vedomyj-xdns-nat <<'NAT'\n"
            + "#!/bin/sh\n"
            + "# VEDOMYJ VPN: external UDP 53 -> __PORT__ (DNS tunnel), only on the interface with the default route.\n"
            + "IF=__IFACE__\n"
            + "[ -n \"$IF\" ] || IF=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i==\"dev\"){print $(i+1); exit}}')\n"
            + "[ -n \"$IF\" ] || exit 0\n"
            + "R=\"-i $IF -p udp --dport 53 -j REDIRECT --to-ports __PORT__\"\n"
            + "case \"$1\" in\n"
            + "  add) iptables -t nat -C PREROUTING $R 2>/dev/null || iptables -t nat -I PREROUTING $R\n"
            + "       if command -v ip6tables >/dev/null 2>&1; then ip6tables -t nat -C PREROUTING $R 2>/dev/null || ip6tables -t nat -I PREROUTING $R 2>/dev/null; fi ;;\n"
            + "  del) while iptables -t nat -D PREROUTING $R 2>/dev/null; do :; done\n"
            + "       if command -v ip6tables >/dev/null 2>&1; then while ip6tables -t nat -D PREROUTING $R 2>/dev/null; do :; done; fi ;;\n"
            + "esac\n"
            + "exit 0\n"
            + "NAT\n"
            + "chmod 755 /usr/local/sbin/vedomyj-xdns-nat\n"
            + "cat > /etc/systemd/system/vedomyj-xdns.service <<UNIT\n"
            + "[Unit]\n"
            + "Description=VEDOMYJ VPN DNS tunnel (Xray XDNS)\n"
            + "After=network-online.target\n"
            + "Wants=network-online.target\n"
            + "\n"
            + "[Service]\n"
            + "User=nobody\n"
            + "Group=$G\n"
            + "Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray\n"
            + "ExecStartPre=+/usr/local/sbin/vedomyj-xdns-nat add\n"
            + "ExecStart=$X run -c /usr/local/etc/xray-xdns/config.json\n"
            + "ExecStopPost=+/usr/local/sbin/vedomyj-xdns-nat del\n"
            + "Restart=on-failure\n"
            + "RestartSec=3\n"
            + "NoNewPrivileges=yes\n"
            + "LimitNOFILE=65535\n"
            + "\n"
            + "[Install]\n"
            + "WantedBy=multi-user.target\n"
            + "UNIT\n"
            + "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then\n"
            + "  ufw allow 53/udp >/dev/null 2>&1; ufw allow __PORT__/udp >/dev/null 2>&1\n"
            + "fi\n"
            + "if command -v firewall-cmd >/dev/null 2>&1; then\n"
            + "  firewall-cmd --permanent --add-port=53/udp >/dev/null 2>&1; firewall-cmd --permanent --add-port=__PORT__/udp >/dev/null 2>&1\n"
            + "  firewall-cmd --reload >/dev/null 2>&1 || true\n"
            + "fi\n"
            + "systemctl daemon-reload\n"
            + "systemctl enable vedomyj-xdns >/dev/null 2>&1 || true\n"
            + "systemctl restart vedomyj-xdns >/dev/null 2>&1\n"
            + "sleep 2\n"
            + "systemctl is-active --quiet vedomyj-xdns || fail xdns_service\n"
            + "echo \"PULT_RESULT:__PORT__|$HAVE|$ENC\"\n";

    public static String xdnsScript(String domain, String uuid, String password, String iface) throws VpsError {
        domain = checkDomain(domain);
        if (uuid == null || !uuid.matches(RX_UUID) || password == null || !password.matches(RX_SECRET)
                || (iface != null && !iface.isEmpty() && !iface.matches(RX_IFACE))) {
            throw new VpsError(Text.t("неверные параметры DNS-туннеля", "wrong DNS tunnel parameters"));
        }
        String need = Links.XDNS_MIN[0] + "." + Links.XDNS_MIN[1] + "." + Links.XDNS_MIN[2];
        return XDNS_SCRIPT.replace("__CONFIG__", Json.write(xdnsServerConfig(domain, uuid, password)))
                .replace("__PORT__", String.valueOf(XDNS_PORT)).replace("__XDNS_MIN__", need)
                .replace("__IFACE__", iface == null ? "" : iface);
    }

    /** Ответ скрипта «порт|версия Xray|открытая часть ключа VLESS Encryption» → {порт, версия, ключ}. */
    public static Object[] parseXdnsResult(String result) throws VpsError {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d{2,5})\\|([0-9][0-9.]{2,20})\\|(" + RX_VLESSENC + ")")
                .matcher(result == null ? "" : result.trim());
        if (!m.matches()) {
            throw new VpsError(Text.t("сервер прислал непонятный ответ", "the server sent an unclear answer"));
        }
        return new Object[]{Integer.parseInt(m.group(1)), m.group(2), m.group(3)};
    }

    /** Ссылка на DNS-туннель: адрес — первый DNS-сервер, в fm — домен, пароль и все DNS-серверы (как make_xdns_link). */
    public static String makeXdnsLink(String domain, String uuid, String password, String enc, String name,
                                      List<String> resolvers) throws VpsError {
        return makeXdnsLink(domain, uuid, password, enc, name, resolvers, "");
    }

    public static String makeXdnsLink(String domain, String uuid, String password, String enc, String name,
                                      List<String> resolvers, String address) throws VpsError {
        domain = checkDomain(domain);
        if (uuid == null || !uuid.matches(RX_UUID) || password == null || !password.matches(RX_SECRET)
                || resolvers == null || resolvers.isEmpty() || enc == null || !enc.matches(RX_VLESSENC)) {
            throw new VpsError(Text.t("неверные параметры DNS-туннеля", "wrong DNS tunnel parameters"));
        }
        String first = resolvers.get(0);
        int cut = first.lastIndexOf(':');
        String host = address == null || address.isEmpty() ? first.substring(0, cut) : address;
        int port = Integer.parseInt(first.substring(cut + 1));
        String fm = Json.write(Links.xdnsMask(domain, password, resolvers));
        String hp = host.contains(":") ? "[" + host + "]" : host;
        return "vless://" + uuid + "@" + hp + ":" + port + "?encryption=" + enc + "&type=kcp&security=none&fm=" + Text.quote(fm)
                + "#" + Text.quote(name);
    }

    // ---------- Свой протокол VEDOMYJ — как proto_* в pult/vps.py (1.28: три варианта — TCP, HTTP, UDP + прыжки) ----------

    static final String PROTO_DIR = "/usr/local/etc/xray-proto";

    static java.util.Map<String, Object> protoCert() {
        return Json.obj("certificateFile", PROTO_DIR + "/cert.pem", "keyFile", PROTO_DIR + "/key.pem");
    }

    /** Настройки службы своего протокола; в скрипте порты и ключ — метки "__PORT__", "__PORT2__", "__UPORT__",
     * "__PORT3__" (HTTPS), "__UPORT2__" (QUIC) и __DEC__ (выбирает сервер). */
    public static java.util.Map<String, Object> protoServerConfig(java.util.Map<String, Object> dial, String uuid, String password) {
        java.util.Map<String, Object> client = Json.obj("clients", Json.arr(Json.obj("id", uuid)), "decryption", "__DEC__");
        return Json.obj(
                "log", Json.obj("loglevel", "warning"),
                "inbounds", Json.arr(
                        Json.obj("tag", "vproto", "listen", "0.0.0.0", "port", "__PORT__", "protocol", "vless", "settings", client,
                                "streamSettings", Json.obj("network", "raw", "finalmask", Dialect.mask(dial, password))),
                        Json.obj("tag", "vproto-http", "listen", "0.0.0.0", "port", "__PORT2__", "protocol", "vless", "settings", client,
                                "streamSettings", Json.obj("network", "xhttp", "xhttpSettings", Dialect.xhttpServer(dial))),
                        Json.obj("tag", "vproto-udp", "listen", "0.0.0.0", "port", "__UPORT__", "protocol", "vless", "settings", client,
                                "streamSettings", Json.obj("network", "kcp", "kcpSettings", Dialect.kcpServer(),
                                        "finalmask", Dialect.udpMask(dial, password, false, ""))),
                        Json.obj("tag", "vproto-https", "listen", "0.0.0.0", "port", "__PORT3__", "protocol", "vless",
                                "settings", Json.obj("clients", Json.arr(Json.obj("id", uuid)), "decryption", "none"),
                                "streamSettings", Json.obj("network", "xhttp", "xhttpSettings", Dialect.xhttpServer(dial), "security", "tls",
                                        "tlsSettings", Json.obj("alpn", Json.arr("h2", "http/1.1"), "certificates", Json.arr(protoCert())))),
                        Json.obj("tag", "vproto-quic", "listen", "0.0.0.0", "port", "__UPORT2__", "protocol", "hysteria",
                                "settings", Json.obj("version", 2L, "clients", Json.arr(Json.obj("auth", password))),
                                "streamSettings", Json.obj("network", "hysteria", "hysteriaSettings", Json.obj("version", 2L), "security", "tls",
                                        "tlsSettings", Json.obj("alpn", Json.arr("h3"), "certificates", Json.arr(protoCert())),
                                        "finalmask", Dialect.quicMask(dial, password)))),
                "outbounds", Json.arr(Json.obj("tag", "direct", "protocol", "freedom"), Json.obj("tag", "block", "protocol", "blackhole")),
                "routing", Json.obj("rules", Json.arr(Json.obj("type", "field", "ip", Json.arr("geoip:private"), "outboundTag", "block"))));
    }

    static final String PROTO_SCRIPT = "#!/bin/bash\n"
            + "# VEDOMYJ VPN: own protocol (VLESS Encryption + per-server dialect) as a separate small Xray service.\n"
            + "# Entrances: TCP, HTTP (XHTTP, many short requests), UDP (mKCP like a video call) + port hopping,\n"
            + "# HTTPS (XHTTP as one stream over TLS, self-signed certificate pinned by clients), QUIC (Hysteria2 like a video call).\n"
            + "say()  { echo \"PULT_STEP:$1\"; }\n"
            + "fail() { echo \"PULT_ERROR:$1\"; exit 1; }\n"
            + "[ \"$(id -u)\" = \"0\" ] || fail root\n"
            + "X=/usr/local/bin/xray\n"
            + "NEED=__MIN__\n"
            + "newer() { [ -n \"$1\" ] && [ \"$(printf '%s\\n%s\\n' \"$NEED\" \"$1\" | sort -V | head -n1)\" = \"$NEED\" ]; }\n"
            + "say proto\n"
            + "export DEBIAN_FRONTEND=noninteractive\n"
            + "HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')\n"
            + "if ! newer \"$HAVE\"; then\n"
            + "  command -v curl >/dev/null 2>&1 || fail proto_xray\n"
            + "  XI=https://github.com/XTLS/Xray-install/raw/main/install-release.sh\n"
            + "  bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install >/tmp/pult-xray-install.log 2>&1 \\\n"
            + "    || bash -c \"$(curl -fsSL --retry 3 $XI)\" @ install --version v26.11.9 >>/tmp/pult-xray-install.log 2>&1 || fail proto_xray\n"
            + "  HAVE=$($X version 2>/dev/null | head -n1 | awk '{print $2}')\n"
            + "  newer \"$HAVE\" || fail proto_xray\n"
            + "fi\n"
            + "systemctl stop vedomyj-proto >/dev/null 2>&1 || true\n"
            + "tcp_busy() { ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE \":$1\\$\"; }\n"
            + "udp_busy() { ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE \":$1\\$\"; }\n"
            + "P1=\"\"; P2=\"\"\n"
            + "for p in __PORTS__; do\n"
            + "  tcp_busy $p && continue\n"
            + "  if [ -z \"$P1\" ]; then P1=$p; elif [ -z \"$P2\" ]; then P2=$p; break; fi\n"
            + "done\n"
            + "[ -n \"$P2\" ] || fail proto_port\n"
            + "U=\"\"\n"
            + "for p in __UPORTS__; do udp_busy $p || { U=$p; break; }; done\n"
            + "[ -n \"$U\" ] || fail proto_uport\n"
            + "P3=\"\"\n"
            + "for p in __HPORTS__; do tcp_busy $p || { P3=$p; break; }; done\n"
            + "[ -n \"$P3\" ] || fail proto_hport\n"
            + "U2=\"\"\n"
            + "for p in __UPORTS__; do [ \"$p\" = \"$U\" ] && continue; udp_busy $p || { U2=$p; break; }; done\n"
            + "[ -n \"$U2\" ] || fail proto_uport\n"
            + "# port hopping: a block of __HOPSIZE__ UDP ports redirected to $U; a block with someone's UDP service is skipped\n"
            + "if ! command -v iptables >/dev/null 2>&1; then\n"
            + "  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq iptables >/dev/null 2>&1\n"
            + "  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q iptables >/dev/null 2>&1\n"
            + "  elif command -v yum >/dev/null 2>&1; then yum install -y -q iptables >/dev/null 2>&1; fi\n"
            + "fi\n"
            + "HOP=0\n"
            + "if command -v iptables >/dev/null 2>&1; then\n"
            + "  USED=$(ss -Hlun 2>/dev/null | awk '{print $4}' | sed 's/.*://')\n"
            + "  h=__HOP__; n=0\n"
            + "  while [ $n -lt __HOPBLOCKS__ ]; do\n"
            + "    e=$((h + __HOPSIZE__ - 1)); clash=0\n"
            + "    for q in $USED; do case \"$q\" in ''|*[!0-9]*) ;; *) [ \"$q\" -ge \"$h\" ] && [ \"$q\" -le \"$e\" ] && clash=1 ;; esac; done\n"
            + "    [ $clash = 0 ] && { HOP=$h; break; }\n"
            + "    h=$((h + __HOPSIZE__)); [ $h -ge $((__HOPFIRST__ + __HOPBLOCKS__ * __HOPSIZE__)) ] && h=__HOPFIRST__\n"
            + "    n=$((n+1))\n"
            + "  done\n"
            + "fi\n"
            + "G=nogroup; getent group nogroup >/dev/null 2>&1 || G=nobody\n"
            + "# VLESS Encryption key (X25519 authentication, the short one): the private part stays here\n"
            + "VE=$($X vlessenc 2>/dev/null)\n"
            + "ENCS=$(printf '%s\\n' \"$VE\" | grep -o '\"encryption\": *\"[^\"]*\"' | sed 's/.*\"\\([^\"]*\\)\"$/\\1/')\n"
            + "DECS=$(printf '%s\\n' \"$VE\" | grep -o '\"decryption\": *\"[^\"]*\"' | sed 's/.*\"\\([^\"]*\\)\"$/\\1/')\n"
            + "ENC=\"\"; DEC=\"\"; i=0\n"
            + "for e in $ENCS; do\n"
            + "  i=$((i+1))\n"
            + "  if [ ${#e} -lt 300 ]; then ENC=$e; DEC=$(printf '%s\\n' \"$DECS\" | sed -n \"${i}p\"); break; fi\n"
            + "done\n"
            + "RX='^mlkem768x25519plus\\.[A-Za-z0-9_.-]{20,300}$'\n"
            + "printf '%s' \"$ENC\" | grep -qE \"$RX\" || fail proto_keys\n"
            + "printf '%s' \"$DEC\" | grep -qE \"$RX\" || fail proto_keys\n"
            + "# fully random look + own padding of lengths and pauses (if the key has the expected shape; otherwise as is)\n"
            + "RND='s/^mlkem768x25519plus\\.native\\.([a-z0-9]+)\\.([A-Za-z0-9_-]+)$/mlkem768x25519plus.random.\\1.__PAD__.\\2/'\n"
            + "OK2='^mlkem768x25519plus\\.random\\.[a-z0-9]+\\.__PADRX__\\.[A-Za-z0-9_-]{20,}$'\n"
            + "E2=$(printf '%s' \"$ENC\" | sed -E \"$RND\"); D2=$(printf '%s' \"$DEC\" | sed -E \"$RND\")\n"
            + "if printf '%s' \"$E2\" | grep -qE \"$OK2\" && printf '%s' \"$D2\" | grep -qE \"$OK2\"; then ENC=$E2; DEC=$D2; fi\n"
            + "mkdir -p /usr/local/etc/xray-proto\n"
            + "# self-signed certificate for HTTPS and QUIC: the name is the dialect's own invented site; clients pin its SHA-256\n"
            + "if ! command -v openssl >/dev/null 2>&1; then\n"
            + "  if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq openssl >/dev/null 2>&1\n"
            + "  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q openssl >/dev/null 2>&1\n"
            + "  elif command -v yum >/dev/null 2>&1; then yum install -y -q openssl >/dev/null 2>&1; fi\n"
            + "fi\n"
            + "command -v openssl >/dev/null 2>&1 || fail proto_cert\n"
            + "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj \"/CN=__HOST__\" \\\n"
            + "  -addext \"subjectAltName=DNS:__HOST__\" -keyout /usr/local/etc/xray-proto/key.pem \\\n"
            + "  -out /usr/local/etc/xray-proto/cert.pem >/dev/null 2>&1 || fail proto_cert\n"
            + "PIN=$(openssl x509 -in /usr/local/etc/xray-proto/cert.pem -outform der 2>/dev/null | sha256sum | cut -d' ' -f1)\n"
            + "printf '%s' \"$PIN\" | grep -qE '^[0-9a-f]{64}$' || fail proto_cert\n"
            + "chown root:$G /usr/local/etc/xray-proto/key.pem /usr/local/etc/xray-proto/cert.pem\n"
            + "chmod 640 /usr/local/etc/xray-proto/key.pem; chmod 644 /usr/local/etc/xray-proto/cert.pem\n"
            + "# bigger socket buffers: QUIC and fast TCP on long lines need them (the kernel default is small)\n"
            + "printf 'net.core.rmem_max=16777216\\nnet.core.wmem_max=16777216\\n' > /etc/sysctl.d/99-vedomyj-proto.conf\n"
            + "sysctl -q -p /etc/sysctl.d/99-vedomyj-proto.conf >/dev/null 2>&1 || true\n"
            + "cat > /usr/local/etc/xray-proto/config.json <<'JSON'\n"
            + "__CONFIG__\n"
            + "JSON\n"
            + "sed -i \"s|__DEC__|$DEC|g; s|\\\"__PORT__\\\"|$P1|; s|\\\"__PORT2__\\\"|$P2|; s|\\\"__UPORT__\\\"|$U|; s|\\\"__PORT3__\\\"|$P3|; s|\\\"__UPORT2__\\\"|$U2|\" /usr/local/etc/xray-proto/config.json\n"
            + "chown root:$G /usr/local/etc/xray-proto/config.json; chmod 640 /usr/local/etc/xray-proto/config.json\n"
            + "XRAY_LOCATION_ASSET=/usr/local/share/xray $X run -test -c /usr/local/etc/xray-proto/config.json >/tmp/pult-proto-test.log 2>&1 || fail proto_config\n"
            + "NATPRE=\"\"; NATPOST=\"\"\n"
            + "if [ \"$HOP\" != 0 ]; then\n"
            + "  cat > /usr/local/sbin/vedomyj-proto-nat <<'NAT'\n"
            + "#!/bin/sh\n"
            + "# VEDOMYJ VPN: UDP @HOP@-@HOPEND@ -> @U@ (port hopping of the own protocol), only on the interface with the default route.\n"
            + "IF=__IFACE__\n"
            + "[ -n \"$IF\" ] || IF=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i==\"dev\"){print $(i+1); exit}}')\n"
            + "[ -n \"$IF\" ] || exit 0\n"
            + "R=\"-i $IF -p udp --dport @HOP@:@HOPEND@ -j REDIRECT --to-ports @U@\"\n"
            + "case \"$1\" in\n"
            + "  add) iptables -t nat -C PREROUTING $R 2>/dev/null || iptables -t nat -I PREROUTING $R\n"
            + "       if command -v ip6tables >/dev/null 2>&1; then ip6tables -t nat -C PREROUTING $R 2>/dev/null || ip6tables -t nat -I PREROUTING $R 2>/dev/null; fi ;;\n"
            + "  del) while iptables -t nat -D PREROUTING $R 2>/dev/null; do :; done\n"
            + "       if command -v ip6tables >/dev/null 2>&1; then while ip6tables -t nat -D PREROUTING $R 2>/dev/null; do :; done; fi ;;\n"
            + "esac\n"
            + "exit 0\n"
            + "NAT\n"
            + "  sed -i \"s|@HOP@|$HOP|g; s|@HOPEND@|$((HOP + __HOPSIZE__ - 1))|g; s|@U@|$U|g\" /usr/local/sbin/vedomyj-proto-nat\n"
            + "  chmod 755 /usr/local/sbin/vedomyj-proto-nat\n"
            + "  NATPRE=\"ExecStartPre=+/usr/local/sbin/vedomyj-proto-nat add\"\n"
            + "  NATPOST=\"ExecStopPost=+/usr/local/sbin/vedomyj-proto-nat del\"\n"
            + "fi\n"
            + "cat > /etc/systemd/system/vedomyj-proto.service <<UNIT\n"
            + "[Unit]\n"
            + "Description=VEDOMYJ VPN own protocol (Xray)\n"
            + "After=network-online.target\n"
            + "Wants=network-online.target\n"
            + "\n"
            + "[Service]\n"
            + "User=nobody\n"
            + "Group=$G\n"
            + "Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray\n"
            + "AmbientCapabilities=CAP_NET_BIND_SERVICE\n"
            + "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
            + "$NATPRE\n"
            + "ExecStart=$X run -c /usr/local/etc/xray-proto/config.json\n"
            + "$NATPOST\n"
            + "Restart=on-failure\n"
            + "RestartSec=3\n"
            + "NoNewPrivileges=yes\n"
            + "LimitNOFILE=65535\n"
            + "\n"
            + "[Install]\n"
            + "WantedBy=multi-user.target\n"
            + "UNIT\n"
            + "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then\n"
            + "  ufw allow $P1/tcp >/dev/null 2>&1; ufw allow $P2/tcp >/dev/null 2>&1; ufw allow $U/udp >/dev/null 2>&1\n"
            + "  ufw allow $P3/tcp >/dev/null 2>&1; ufw allow $U2/udp >/dev/null 2>&1\n"
            + "  [ \"$HOP\" != 0 ] && ufw allow $HOP:$((HOP + __HOPSIZE__ - 1))/udp >/dev/null 2>&1\n"
            + "fi\n"
            + "if command -v firewall-cmd >/dev/null 2>&1; then\n"
            + "  firewall-cmd --permanent --add-port=$P1/tcp --add-port=$P2/tcp --add-port=$U/udp --add-port=$P3/tcp --add-port=$U2/udp >/dev/null 2>&1\n"
            + "  [ \"$HOP\" != 0 ] && firewall-cmd --permanent --add-port=$HOP-$((HOP + __HOPSIZE__ - 1))/udp >/dev/null 2>&1\n"
            + "  firewall-cmd --reload >/dev/null 2>&1 || true\n"
            + "fi\n"
            + "systemctl daemon-reload\n"
            + "systemctl enable vedomyj-proto >/dev/null 2>&1 || true\n"
            + "systemctl restart vedomyj-proto >/dev/null 2>&1\n"
            + "sleep 2\n"
            + "systemctl is-active --quiet vedomyj-proto || fail proto_service\n"
            + "echo \"PULT_RESULT:$P1|$P2|$U|$HOP|$HAVE|$ENC|$P3|$U2|$PIN\"\n";

    public static String protoScript(java.util.Map<String, Object> dial, String uuid, String password) throws VpsError {
        return protoScript(dial, uuid, password, "");
    }

    /** iface — только для проверок (сетевое пространство); на сервере — интерфейс маршрута по умолчанию. */
    public static String protoScript(java.util.Map<String, Object> dial, String uuid, String password, String iface) throws VpsError {
        java.util.Map<String, Object> d;
        try {
            d = Dialect.check(dial, true);
        } catch (IllegalArgumentException e) {
            throw new VpsError(Text.t("неверные параметры своего протокола", "wrong own protocol parameters"));
        }
        if (uuid == null || !uuid.matches(RX_UUID) || password == null || !password.matches(RX_SECRET)
                || (iface != null && !iface.isEmpty() && !iface.matches(RX_IFACE))) {
            throw new VpsError(Text.t("неверные параметры своего протокола", "wrong own protocol parameters"));
        }
        String pad = (String) d.get("encPad");
        return PROTO_SCRIPT.replace("__CONFIG__", Json.write(protoServerConfig(d, uuid, password)))
                .replace("__MIN__", Dialect.PROTO_MIN[0] + "." + Dialect.PROTO_MIN[1] + "." + Dialect.PROTO_MIN[2])
                .replace("__PORTS__", join(Dialect.PORTS)).replace("__UPORTS__", join(Dialect.UPORTS))
                .replace("__HPORTS__", join(Dialect.HPORTS)).replace("__HOST__", (String) d.get("host"))
                .replace("__HOPFIRST__", String.valueOf(Dialect.HOP_FIRST)).replace("__HOPBLOCKS__", String.valueOf(Dialect.HOP_BLOCKS))
                .replace("__HOPSIZE__", String.valueOf(Dialect.HOP_SIZE)).replace("__HOP__", String.valueOf(d.get("hop")))
                .replace("__PADRX__", pad.replace(".", "\\.")).replace("__PAD__", pad)
                .replace("__IFACE__", iface == null ? "" : iface);
    }

    private static String join(int[] ports) {
        StringBuilder b = new StringBuilder();
        for (int p : ports) {
            b.append(b.length() == 0 ? "" : " ").append(p);
        }
        return b.toString();
    }

    private static boolean in(int[] ports, int p) {
        for (int x : ports) {
            if (x == p) {
                return true;
            }
        }
        return false;
    }

    /** Ответ скрипта своего протокола: порты вариантов, начало прыжков (0 — без них), версия Xray, ключ;
     * 1.36 — ещё HTTPS, QUIC и отпечаток сертификата (0 и "" у серверов прежних версий). */
    public static final class ProtoResult {
        public final int tcp, http, udp, hop, https, quic;
        public final String ver, enc, pin;

        ProtoResult(int tcp, int http, int udp, int hop, String ver, String enc) {
            this(tcp, http, udp, hop, ver, enc, 0, 0, "");
        }

        ProtoResult(int tcp, int http, int udp, int hop, String ver, String enc, int https, int quic, String pin) {
            this.tcp = tcp;
            this.http = http;
            this.udp = udp;
            this.hop = hop;
            this.ver = ver;
            this.enc = enc;
            this.https = https;
            this.quic = quic;
            this.pin = pin;
        }
    }

    /** «TCP|HTTP|UDP|прыжки|версия|ключ»; ответ 1.26 («порт|версия|ключ») — только вариант TCP. */
    public static ProtoResult parseProtoResult(String result) throws VpsError {
        String r = result == null ? "" : result.trim();
        VpsError bad = new VpsError(Text.t("сервер прислал непонятный ответ", "the server sent an unclear answer"));
        java.util.regex.Matcher nm = java.util.regex.Pattern.compile("(.+)\\|(\\d{2,5})\\|(\\d{2,5})\\|([0-9a-f]{64})").matcher(r);
        if (nm.matches()) {
            ProtoResult base = parseProtoResult(nm.group(1));
            int p3 = Integer.parseInt(nm.group(2)), pq = Integer.parseInt(nm.group(3));
            if (base.udp == 0 || !in(Dialect.HPORTS, p3) || !in(Dialect.UPORTS, pq) || pq == base.udp) {
                throw bad;
            }
            return new ProtoResult(base.tcp, base.http, base.udp, base.hop, base.ver, base.enc, p3, pq, nm.group(4));
        }
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                "(\\d{2,5})\\|(\\d{2,5})\\|(\\d{2,5})\\|(\\d{1,5})\\|([0-9][0-9.]{2,20})\\|(" + RX_VLESSENC + ")").matcher(r);
        if (m.matches()) {
            int p1 = Integer.parseInt(m.group(1)), p2 = Integer.parseInt(m.group(2)), pu = Integer.parseInt(m.group(3));
            int hop = Integer.parseInt(m.group(4));
            boolean hopOk = hop == 0 || (hop >= Dialect.HOP_FIRST && hop < Dialect.HOP_FIRST + Dialect.HOP_BLOCKS * Dialect.HOP_SIZE
                    && (hop - Dialect.HOP_FIRST) % Dialect.HOP_SIZE == 0);
            if (!in(Dialect.PORTS, p1) || !in(Dialect.PORTS, p2) || p1 == p2 || !in(Dialect.UPORTS, pu) || !hopOk) {
                throw bad;
            }
            return new ProtoResult(p1, p2, pu, hop, m.group(5), m.group(6));
        }
        m = java.util.regex.Pattern.compile("(\\d{2,5})\\|([0-9][0-9.]{2,20})\\|(" + RX_VLESSENC + ")").matcher(r);
        if (!m.matches() || !in(Dialect.PORTS, Integer.parseInt(m.group(1)))) {
            throw bad;
        }
        return new ProtoResult(Integer.parseInt(m.group(1)), 0, 0, 0, m.group(2), m.group(3));
    }

    private static VpsError protoBad() {
        return new VpsError(Text.t("неверные параметры своего протокола", "wrong own protocol parameters"));
    }

    private static void protoOk(String uuid, String password, String enc, int port) throws VpsError {
        if (uuid == null || !uuid.matches(RX_UUID) || password == null || !password.matches(RX_SECRET)
                || enc == null || !enc.matches(RX_VLESSENC) || port <= 0 || port >= 65536) {
            throw protoBad();
        }
    }

    /** Вариант TCP: VLESS с шифрованием поверх голого TCP, диалект — в маскировке fm. */
    public static String makeProtoLink(String host, int port, String uuid, String enc, java.util.Map<String, Object> dial,
                                       String password, String name) throws VpsError {
        java.util.Map<String, Object> d;
        try {
            d = Dialect.check(dial);
        } catch (IllegalArgumentException e) {
            throw protoBad();
        }
        protoOk(uuid, password, enc, port);
        String fm = Json.write(Dialect.mask(d, password));
        String hp = host.contains(":") ? "[" + host + "]" : host;
        return "vless://" + uuid + "@" + hp + ":" + port + "?encryption=" + enc + "&type=raw&security=none&fm=" + Text.quote(fm)
                + "#" + Text.quote(name);
    }

    /** Вариант HTTP: XHTTP по обычному HTTP, путь и сайт — из диалекта. */
    public static String makeProtoHttpLink(String host, int port, String uuid, String enc, java.util.Map<String, Object> dial,
                                           String name) throws VpsError {
        java.util.Map<String, Object> d;
        try {
            d = Dialect.check(dial, true);
        } catch (IllegalArgumentException e) {
            throw protoBad();
        }
        protoOk(uuid, "xxxxxxxxxxxxxxxx", enc, port);
        String extra = Json.write(Dialect.xhttpExtra(d));
        String hp = host.contains(":") ? "[" + host + "]" : host;
        return "vless://" + uuid + "@" + hp + ":" + port + "?encryption=" + enc + "&type=xhttp&security=none"
                + "&path=" + Text.quote((String) d.get("path")) + "&host=" + Text.quote((String) d.get("host")) + "&mode=packet-up"
                + "&extra=" + Text.quote(extra) + "#" + Text.quote(name);
    }

    /** Вариант UDP: mKCP под видом RTP, прыжки по блоку портов hop… (0 — без прыжков). */
    public static String makeProtoUdpLink(String host, int port, String uuid, String enc, java.util.Map<String, Object> dial,
                                          String password, String name, int hop) throws VpsError {
        java.util.Map<String, Object> d;
        try {
            java.util.Map<String, Object> dd = new java.util.LinkedHashMap<String, Object>(dial);
            if (hop != 0) {
                dd.put("hop", (long) hop);
            }
            d = Dialect.check(dd, true);
        } catch (IllegalArgumentException e) {
            throw protoBad();
        }
        protoOk(uuid, password, enc, port);
        String fm = Json.write(Dialect.udpMask(d, password, true, hop != 0 ? host : ""));
        String hp = host.contains(":") ? "[" + host + "]" : host;
        return "vless://" + uuid + "@" + hp + ":" + port + "?encryption=" + enc + "&type=kcp&security=none&fm=" + Text.quote(fm)
                + "#" + Text.quote(name);
    }

    /** 1.36, вариант HTTPS: XHTTP одним потоком по TLS, самоподписанный сертификат закреплён отпечатком (pcs). */
    public static String makeProtoHttpsLink(String host, int port, String uuid, java.util.Map<String, Object> dial, String pin,
                                            String name) throws VpsError {
        java.util.Map<String, Object> d;
        try {
            d = Dialect.check(dial, true);
        } catch (IllegalArgumentException e) {
            throw protoBad();
        }
        if (uuid == null || !uuid.matches(RX_UUID) || pin == null || !pin.matches("[0-9a-f]{64}") || port <= 0 || port >= 65536) {
            throw protoBad();
        }
        String extra = Json.write(Dialect.xhttpExtra(d));
        String hp = host.contains(":") ? "[" + host + "]" : host;
        return "vless://" + uuid + "@" + hp + ":" + port + "?encryption=none&type=xhttp&security=tls&sni=" + Text.quote((String) d.get("host"))
                + "&alpn=h2&fp=chrome&pcs=" + pin + "&path=" + Text.quote((String) d.get("path")) + "&host=" + Text.quote((String) d.get("host"))
                + "&mode=stream-one&extra=" + Text.quote(extra) + "#" + Text.quote(name);
    }

    /** 1.36, вариант QUIC: Hysteria2 поверх Salamander, снаружи RTP (fm), сертификат закреплён (pinSHA256). */
    public static String makeProtoQuicLink(String host, int port, java.util.Map<String, Object> dial, String password, String pin,
                                           String name) throws VpsError {
        java.util.Map<String, Object> d;
        try {
            d = Dialect.check(dial, true);
        } catch (IllegalArgumentException e) {
            throw protoBad();
        }
        if (password == null || !password.matches(RX_SECRET) || pin == null || !pin.matches("[0-9a-f]{64}") || port <= 0 || port >= 65536) {
            throw protoBad();
        }
        String fm = Json.write(Dialect.quicMask(d, password));
        String hp = host.contains(":") ? "[" + host + "]" : host;
        return "hysteria2://" + password + "@" + hp + ":" + port + "/?sni=" + Text.quote((String) d.get("host")) + "&alpn=h3&pinSHA256=" + pin
                + "&fm=" + Text.quote(fm) + "#" + Text.quote(name);
    }

    /** Все варианты по ответу скрипта: [{вариант, ссылка}] — TCP, HTTP, UDP, HTTPS, QUIC (сколько поставил сервер). */
    public static java.util.List<String[]> makeProtoLinks(String host, ProtoResult r, String uuid, java.util.Map<String, Object> dial,
                                                          String password, String name) throws VpsError {
        java.util.List<String[]> out = new java.util.ArrayList<String[]>();
        out.add(new String[]{"tcp", makeProtoLink(host, r.tcp, uuid, r.enc, dial, password, name + Dialect.kindName("tcp"))});
        if (r.http != 0) {
            out.add(new String[]{"http", makeProtoHttpLink(host, r.http, uuid, r.enc, dial, name + Dialect.kindName("http"))});
        }
        if (r.udp != 0) {
            out.add(new String[]{"udp", makeProtoUdpLink(host, r.udp, uuid, r.enc, dial, password, name + Dialect.kindName("udp"), r.hop)});
        }
        if (r.https != 0 && !r.pin.isEmpty()) {
            out.add(new String[]{"https", makeProtoHttpsLink(host, r.https, uuid, dial, r.pin, name + Dialect.kindName("https"))});
        }
        if (r.quic != 0 && !r.pin.isEmpty()) {
            out.add(new String[]{"quic", makeProtoQuicLink(host, r.quic, dial, password, r.pin, name + Dialect.kindName("quic"))});
        }
        return out;
    }
}
