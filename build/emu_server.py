"""1.39.3: сервер для проверки на эмуляторе Android в GitHub — как настоящий VPS владельца.

Ставит скриптами программы основной вход (Reality TCP + XHTTP), свой протокол (TCP, HTTP, HTTPS, UDP, QUIC) и
подписку с коротким ключом Enigma. Эмулятор видит эту машину по адресу 10.0.2.2. Итог — /tmp/emu_server.json:
{"key": "enigma://10.0.2.2:2097/…", "links": [...]}. Запуск: sudo python3 build/emu_server.py
"""

import json
import os
import re
import subprocess
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pult import dialect, vps  # noqa: E402

EMU_HOST = "10.0.2.2"  # так эмулятор Android видит компьютер, на котором запущен


def sh(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def run(body: str, timeout: int = 900) -> tuple[str, str]:
    out = subprocess.run(["bash", "-s"], input=body, capture_output=True, text=True, timeout=timeout)
    res = next((ln[12:] for ln in out.stdout.splitlines() if ln.startswith("PULT_RESULT:")), "")
    err = next((ln[11:] for ln in out.stdout.splitlines() if ln.startswith("PULT_ERROR:")), "")
    if not res:
        print(out.stdout[-1500:], out.stderr[-800:])
    return res, err


def free_443() -> None:
    busy = sh(f"ss -ltnpH 'sport = :{vps.PORT_TCP}'").strip()
    for pid in sorted(set(re.findall(r"pid=(\d+)", busy))):
        unit = sh(f"ps -o unit= -p {pid}").strip()
        sh(f"systemctl stop '{unit}'" if unit.endswith(".service") else f"kill {pid}")
    time.sleep(1)


def main() -> int:
    free_443()
    res, err = run(vps.script())
    if not res:
        print("Основной вход не поставился:", err)
        return 1
    links = vps.make_links(EMU_HOST, res, "CI")[:2]
    print("Основной вход: ok")
    dial, uid, pw = dialect.make(), str(uuid.uuid4()), vps.xdns_password()
    pres, perr = run(vps.proto_script(dial, uid, pw), 600)
    if pres:
        r = vps.parse_proto_result(pres)
        links += [ln for _k, ln in vps.make_proto_links(EMU_HOST, r, uid, dial, pw, "CI · Свой протокол")]
        # только для CI: эмулятор приходит на эту машину через lo, мимо PREROUTING внешнего интерфейса, где сервер
        # перенаправляет блок «прыжков» UDP на свой порт, — повторяем перенаправление для локальных пакетов
        if r.get("hop") and r.get("udp"):
            sh(f"iptables -t nat -I OUTPUT -o lo -p udp --dport {r['hop']}:{r['hop'] + 999} "
               f"-j REDIRECT --to-ports {r['udp']}")
        print("Свой протокол: ok")
    else:
        print("Свой протокол не поставился:", perr)
    token = vps.sub_token()
    sres, serr = run(vps.sub_script(EMU_HOST, {token: links}, install=True, tls="internal"), 600)
    pport, pin = vps.parse_sub_pin(sres)
    key = vps.enigma_key(EMU_HOST, pport, token, pin) if pin else ""
    print("Подписка (ключ Enigma):", "ok" if key else f"нет ({serr or vps.sub_pin_why(sres)})")
    with open("/tmp/emu_server.json", "w", encoding="utf-8") as f:
        json.dump({"key": key, "links": links}, f)
    os.chmod("/tmp/emu_server.json", 0o644)
    print(f"Ссылок: {len(links)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
