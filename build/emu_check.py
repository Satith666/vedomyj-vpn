"""1.39.3: проверка APK на настоящем эмуляторе Android в GitHub (запускается из android-emu.yml, когда эмулятор
загрузился). Ставит APK, разрешает VPN без окна, отдаёт приложению заказ автопроверки (ключ Enigma от сервера
build/emu_server.py) и ждёт отчёт. Падает (код 1), если в отчёте есть шаг «ОШИБКА» или приложение вылетело.
"""

import glob
import json
import os
import subprocess
import sys
import time

PKG = "com.vedomyj.vpn"
ACTIVITY = f"{PKG}/com.pultvpn.app.phone.MainActivity"
FILES = f"/sdcard/Android/data/{PKG}/files"
OUT = os.environ.get("EMU_OUT", "/tmp/emu-out")


def adb(*args: str, timeout: float = 30) -> str:
    """adb с коротким ожиданием: если эмулятор завис, не ждём час. Вывод — во временный файл, а не в канал:
    сервер adb, запущенный этим вызовом, держит канал открытым, и subprocess.run ждал бы его вечно."""
    import tempfile
    with tempfile.TemporaryFile() as out:
        p = subprocess.Popen(["adb", *args], stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             start_new_session=True)
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                p.kill()
            return "ADB_TIMEOUT"
        out.seek(0)
        return out.read().decode("utf-8", "replace")


def pick_apk() -> str:
    apks = sorted(glob.glob("apk/*.apk"))
    for want in ("x86_64", ""):
        for a in apks:
            low = os.path.basename(a).lower()
            if want in low and "arm" not in low:
                return a
    return apks[0] if apks else ""


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    apk = pick_apk()
    if not apk:
        print("Нет APK в apk/")
        return 1
    print("APK:", os.path.basename(apk))
    out = adb("install", "-r", "-g", apk, timeout=300)
    if "Success" not in out:
        print("APK не встал:", out[-500:])
        return 1
    adb("shell", "appops", "set", PKG, "ACTIVATE_VPN", "allow")
    adb("logcat", "-b", "all", "-c")
    srv = json.load(open("/tmp/emu_server.json", encoding="utf-8"))
    req = {"key": srv.get("key", ""), "links": "" if srv.get("key") else "\n".join(srv.get("links", [])),
           "steps": []}
    adb("shell", "am", "start", "-n", ACTIVITY)
    for _ in range(40):
        if "No such file" not in adb("shell", "ls", FILES):
            break
        time.sleep(1)
    with open("/tmp/autotest.json", "w", encoding="utf-8") as f:
        json.dump(req, f)
    print(adb("push", "/tmp/autotest.json", f"{FILES}/autotest.json").strip()[-200:])
    adb("shell", "am", "force-stop", PKG)
    adb("shell", "am", "start", "-n", ACTIVITY)
    last, started, restarts, stuck = "", time.time(), 0, 0
    beat = started
    while time.time() - started < 1800:
        prog = adb("shell", "cat", f"{FILES}/autotest-progress.txt").strip()
        if prog == "ADB_TIMEOUT":
            stuck += 1
            print(f"   [{int(time.time() - started)} с] эмулятор не отвечает adb ({stuck})", flush=True)
            if stuck >= 8:
                print("   ЭМУЛЯТОР ЗАВИС — прерываю", flush=True)
                break
            time.sleep(5)
            continue
        stuck = 0
        if prog and prog != last and "No such file" not in prog:
            print(f"   [{int(time.time() - started)} с] {prog}", flush=True)
            last, beat = prog, time.time()
        elif time.time() - beat > 60:
            print(f"   [{int(time.time() - started)} с] …всё ещё: {last}", flush=True)
            beat = time.time()
        if prog == "Готово":
            break
        if not adb("shell", "pidof", PKG).strip() and time.time() - started > 30:
            restarts += 1
            print("   ПРИЛОЖЕНИЕ ЗАКРЫЛОСЬ (вылет?) — перезапуск", restarts, flush=True)
            if restarts > 3:
                break
            adb("shell", "am", "start", "-n", ACTIVITY)
        time.sleep(4)
    report = adb("shell", "cat", f"{FILES}/autotest-report.txt")
    rep_json = adb("shell", "cat", f"{FILES}/autotest-report.json")
    crash = adb("logcat", "-d", "-b", "crash", timeout=60)
    applog = adb("logcat", "-d", "-v", "time", "--pid", adb("shell", "pidof", PKG).strip() or "0")
    full = adb("logcat", "-d", "-v", "time", "-b", "main,system", timeout=60)
    for name, text in (("report.txt", report), ("report.json", rep_json), ("crash.txt", crash),
                       ("app-logcat.txt", applog), ("logcat.txt", full)):
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            f.write(text)
    print("\n=========== ОТЧЁТ ПРИЛОЖЕНИЯ ===========")
    print(report)
    bad = []
    try:
        for s in json.loads(rep_json).get("steps", []):
            if s.get("state") == "error":
                bad.append(s.get("title", "?"))
    except ValueError:
        bad.append("отчёта нет — приложение не дописало его")
    if crash.strip() and (PKG in crash or "FATAL" in crash):
        print("\n=========== ВЫЛЕТЫ ===========")
        print(crash[-6000:])
        bad.append("вылет приложения")
    if restarts:
        bad.append(f"приложение закрывалось {restarts} раз")
    if stuck >= 8:
        bad.append("эмулятор завис")
    print("\nИтог:", "всё в порядке" if not bad else "ОШИБКИ: " + "; ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
