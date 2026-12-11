"""1.36.3: настоящая проверка «Не спрашивать разрешение Windows каждый раз» на Windows (GitHub Actions).

Порядок как у человека: первый запуск помощника — обычный (с окном; на машине GitHub окна нет, права уже есть),
программа ставит копию в Program Files и задачу Планировщика; второй запуск — задачей, без окна; Xray запускается
из копии; выключили — задача и описание копии убраны. Нужен скачанный Xray (field_check.py --ci).
Запуск: python build/admin_task_check.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP_DIR)

from pult import admin_helper as ah, elevated  # noqa: E402

FAILS: list[str] = []


def check(ok: bool, text: str) -> None:
    print(("OK   " if ok else "FAIL ") + text, flush=True)
    if not ok:
        FAILS.append(text)


def task_exists() -> bool:
    r = subprocess.run(["schtasks", "/query", "/tn", ah.TASK_NAME], capture_output=True)
    return r.returncode == 0


def exe_of(pid: int) -> str:
    r = subprocess.run(["powershell", "-NoProfile", "-Command", f"(Get-Process -Id {pid}).Path"],
                       capture_output=True, encoding="oem", errors="replace")
    return (r.stdout or "").strip()


def main() -> int:
    if os.name != "nt":
        print("только Windows")
        return 0
    xray_exe = os.path.join(APP_DIR, "bin", "xray.exe")
    if not os.path.isfile(xray_exe):
        print("Xray не скачан — сначала python field_check.py --ci")
        return 1
    data = tempfile.mkdtemp(prefix="enigma-admin-")
    bin_dir = os.path.join(data, "bin")  # своя копия Xray: её потом «обновим», не трогая настоящую
    os.makedirs(bin_dir)
    import shutil
    shutil.copy2(xray_exe, os.path.join(bin_dir, "xray.exe"))
    xray_exe = os.path.join(bin_dir, "xray.exe")
    cfg = os.path.join(data, "xray-test.json")
    with open(cfg, "w", encoding="utf-8") as f:
        json.dump({"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": 18999,
                   "protocol": "socks", "settings": {"udp": False}}], "outbounds": [{"protocol": "freedom"}]}, f)
    on = {"v": True}
    a = elevated.AdminHelper(APP_DIR, data, {"xray": xray_exe}, use_task=lambda: on["v"], log=print)

    check(a.task_state() == "stale", f"до установки копии нет (состояние {a.task_state()})")
    a.ensure()
    check(not a.via_task, "первый запуск — обычный")
    t0 = time.time()
    time.sleep(0.5)
    while a._installing and time.time() - t0 < 300:  # программа сама ставит копию в фоне
        time.sleep(0.5)
    check(True, f"установка копии заняла {time.time() - t0:.1f} с")
    check(task_exists(), "задача Планировщика есть")
    check(a.task_state() == "ready", f"копия свежая (состояние {a.task_state()})")
    m = ah.read_manifest()
    check(bool(m) and all(v.lower().startswith(ah.trust_dir().lower()) for v in m["allowed"].values()),
          "в описании — только программы из копии")
    a.shutdown()
    time.sleep(2)

    t0 = time.time()
    a.ensure()
    check(a.via_task, f"второй запуск — задачей, без окна ({time.time() - t0:.1f} с)")
    r = a.start("t", "xray", ["run", "-c", cfg])
    check(bool(r.get("ok")), f"Xray запущен помощником из задачи: {r.get('error', '')}")
    if r.get("ok"):
        path = exe_of(int(r["pid"]))
        check(path.lower().startswith(ah.trust_dir().lower()), f"Xray — из копии в Program Files: {path}")
        a.stop("t")
    r = a.start("t", "xray", ["run", "-c", os.path.join(tempfile.gettempdir(), "evil.json")])
    check(not r.get("ok"), "конфиг вне папки программы не принят и в режиме задачи")

    # поменялось ядро — копия устарела, задача не используется
    a._key_cache = ()
    with open(xray_exe, "ab") as f:
        f.write(b"\0")
    check(a.task_state() == "stale", "после обновления ядра копия устарела")

    on["v"] = False
    a.trust_remove()
    a.shutdown()
    time.sleep(1)
    check(not task_exists(), "выключили — задачи нет")
    check(not ah.read_manifest(), "выключили — описания копии нет")
    print("\nИтог: " + ("всё в порядке" if not FAILS else f"ошибок {len(FAILS)}"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
