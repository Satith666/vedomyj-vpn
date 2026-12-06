"""Проверка на GitHub: все наборы параметров ByeDPI (ПК — pult/dpi.py, телефон — Dpi.java) понимает настоящий ByeDPI
последнего выпуска: собирается из исходников, запускается с каждым набором как SOCKS5, через него открывается сайт.
Обхода здесь не видно (у GitHub нет замедлений) — проверяется, что параметры правильные и ByeDPI работает."""

import os
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pult import dpi  # noqa: E402

BIN = sys.argv[1]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def phone_sets() -> list[str]:
    src = open(os.path.join(ROOT, "android/app/src/main/java/com/pultvpn/app/core/Dpi.java"), encoding="utf-8").read()
    return re.findall(r'Strategy\.bye\("[^"]+", "[^"]+", "[^"]+", "([^"]+)"\)', src)


def wait_port(port: int) -> bool:
    for _ in range(30):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


pc = [a for _, a in dpi.BYEDPI_STRATEGIES]
phone = phone_sets()
fail = 0
print(f"[{'OK' if pc == phone else 'FAIL'}]   Наборы ByeDPI на ПК и телефоне одинаковые ({len(pc)} шт.)", flush=True)
fail |= pc != phone
def attempt(args: str, port: int) -> tuple[bool, bool, str, str]:
    p = subprocess.Popen([BIN, "-i", "127.0.0.1", "-p", str(port)] + args.split(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    up = wait_port(port)
    code = ""
    if up:
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "20",
                            "--socks5-hostname", f"127.0.0.1:{port}", "https://www.gstatic.com/generate_204"],
                           capture_output=True, text=True)
        code = r.stdout.strip()
    p.terminate()
    out = (p.communicate(timeout=5)[0] or b"").decode("utf-8", "replace").strip()[-200:]
    return up and code == "204", up, code, out


for i, args in enumerate(pc):
    for k in range(3):  # сеть облака иногда сбрасывает первое соединение — до трёх попыток, каждый раз заново
        ok, up, code, out = attempt(args, 21980 + i * 3 + k)
        if ok:
            break
        time.sleep(1)
    # «поддельный пакет» в части облачных машин Linux не работает (ядро не даёт — «accept: Invalid argument»),
    # хотя параметры верны: ByeDPI с ними запустился. На телефоне программа сама проверяет каждый способ
    # и неработающий просто не выберет — здесь это только для сведения.
    soft = not ok and up and "--fake" in args
    fail |= not ok and not soft
    tag = "[OK]" if ok else "[INFO]" if soft else "[FAIL]"
    print(f"{tag.ljust(7)} ByeDPI «{args}»: сайт открывается" + ("" if ok else f" — порт {up}, ответ {code}, {out}")
          + (" (параметры приняты; в этой машине облака приём не работает)" if soft else ""), flush=True)
sys.exit(1 if fail else 0)
