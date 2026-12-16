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


def run_pass(req: dict, tag: str) -> tuple[str, str, int, int]:
    """Один проход автопроверки: заказ → приложение → отчёт. → (отчёт текстом, JSON, перезапусков, зависаний adb)."""
    adb("shell", "rm", "-f", f"{FILES}/autotest-report.txt", f"{FILES}/autotest-report.json",
        f"{FILES}/autotest-progress.txt")
    with open("/tmp/autotest.json", "w", encoding="utf-8") as f:
        json.dump(req, f)
    print(f"[{tag}]", adb("push", "/tmp/autotest.json", f"{FILES}/autotest.json").strip()[-200:])
    adb("shell", "am", "force-stop", PKG)
    adb("shell", "am", "start", "-n", ACTIVITY)
    last, started, restarts, stuck = "", time.time(), 0, 0
    beat = beat_change = started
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
            last, beat, beat_change = prog, time.time(), time.time()
        elif time.time() - beat_change > 420:
            print(f"   [{int(time.time() - started)} с] шаг «{last}» идёт больше 7 минут — забираю отчёт (в нём стеки)", flush=True)
            break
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
    return report, rep_json, restarts, stuck


def error_steps(rep_json: str) -> list[str]:
    try:
        return [s.get("title", "?") for s in json.loads(rep_json).get("steps", []) if s.get("state") == "error"]
    except ValueError:
        return ["отчёта нет — приложение не дописало его"]


# 1.39.3: «как в России» — 1.1.1.1 и Google (вместе с их DNS) молча не отвечают, наружу DNS (порт 53) — только до
# DNS Яндекса; свой DNS машины GitHub (168.63.129.16) и локальный — как DNS провайдера, он работает
RU_RULES = [
    "OUTPUT -d 1.1.1.1 -j DROP",
    "OUTPUT -d 1.0.0.1 -j DROP",
    "OUTPUT -d 8.8.8.8 -j DROP",
    "OUTPUT -d 8.8.4.4 -j DROP",
    "OUTPUT -p udp --dport 53 ! -d 77.88.8.8 -m addrtype ! --dst-type LOCAL -m iprange ! --dst-range 168.63.129.16-168.63.129.16 -j DROP",
    "OUTPUT -p tcp --dport 53 ! -d 77.88.8.8 -m addrtype ! --dst-type LOCAL -m iprange ! --dst-range 168.63.129.16-168.63.129.16 -j DROP",
]


def ru_rules(on: bool) -> None:
    # только для эмулятора (он работает от этого пользователя): «заграничный» сервер на той же машине работает от
    # root и должен ходить в интернет как раньше — иначе он сам не узнаёт адреса сайтов, и проверка серверов врёт
    owner = ["-m", "owner", "--uid-owner", str(os.getuid())]
    for rule in RU_RULES:
        parts = rule.split()
        subprocess.run(["sudo", "iptables", "-I" if on else "-D", parts[0], *owner, *parts[1:]], capture_output=True)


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
    report, rep_json, restarts, stuck = run_pass(req, "обычная сеть")
    bad = error_steps(rep_json)
    print("\n=========== ОТЧЁТ ПРИЛОЖЕНИЯ ===========")
    print(report)
    # 2-й проход: сеть «как в России» — приложение не должно говорить «интернета нет», когда он есть
    ru_report, ru_json = "", ""
    if stuck < 8 and os.environ.get("EMU_RU", "1") == "1":
        print("\n=========== ПРОХОД «КАК В РОССИИ» (закрыты 1.1.1.1, Google, чужой DNS) ===========", flush=True)
        ru_rules(True)
        try:
            ru_report, ru_json, r2, s2 = run_pass({"steps": ["connect", "sites", "full", "dpi"]}, "как в России")
        finally:
            ru_rules(False)
        restarts += r2
        stuck = max(stuck, s2)
        print(ru_report)
        bad += [f"«как в России»: {t}" for t in error_steps(ru_json)]
        low = ru_report.lower()
        for phrase in ("интернета нет даже без vpn", "no internet even without vpn", "dns телефона не отвечает",
                       "the phone's dns doesn't answer", "ядро проверки не выходит в интернет напрямую"):
            if phrase in low:
                bad.append(f"«как в России»: приложение ошибочно пишет «{phrase}»")
    # 3-й проход: как на телефоне владельца — VPN выключен, «Обход замедлений» + «Работать и без VPN»
    # (приложение занимает VPN Android ради обхода); проверка серверов и полная проверка в этом состоянии
    fl_report, fl_json = "", ""
    if stuck < 8 and os.environ.get("EMU_FILTER", "1") == "1":
        print("\n=========== ПРОХОД «ОБХОД БЕЗ VPN» (VPN выключен, работает обход) ===========", flush=True)
        fl_report, fl_json, r3, s3 = run_pass({"steps": ["servers", "dpi", "full"], "vpn_off": True,
                                               "dpi": {"dpi_enabled": True, "dpi_without_vpn": True}}, "обход без VPN")
        restarts += r3
        stuck = max(stuck, s3)
        print(fl_report)
        bad += [f"«обход без VPN»: {t}" for t in error_steps(fl_json)]
    crash = adb("logcat", "-d", "-b", "crash", timeout=60)
    applog = adb("logcat", "-d", "-v", "time", "--pid", adb("shell", "pidof", PKG).strip() or "0")
    full = adb("logcat", "-d", "-v", "time", "-b", "main,system", timeout=60)
    for name, text in (("report.txt", report), ("report.json", rep_json), ("report-ru.txt", ru_report),
                       ("report-ru.json", ru_json), ("report-filter.txt", fl_report), ("report-filter.json", fl_json), ("crash.txt", crash), ("app-logcat.txt", applog), ("logcat.txt", full)):
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            f.write(text)
    if bad or restarts:
        # артефакты не всем доступны — главное из журнала приложения прямо в вывод проверки
        print("\n=========== ЖУРНАЛ ПРИЛОЖЕНИЯ (хвост) ===========")
        noise = ("TrafficStats", "EGL_emulation", "glBindAttrib", "OpenGLRenderer", "HostConnection", "Choreographer")
        print("\n".join([ln for ln in applog.splitlines() if not any(n in ln for n in noise)][-150:]))
    if crash.strip() and (PKG in crash or "FATAL" in crash):
        print("\n=========== ВЫЛЕТЫ ===========")
        print(crash[-6000:])
        bad.append("вылет приложения")
        # что сказала библиотека туннеля перед вылетом (Go пишет panic в журнал Android)
        import re as _re
        hits = [ln for ln in full.splitlines() if _re.search(
            r"panic|fatal error|goroutine |AmneziaWG|GoBackend|awg|wireguard|libwg|UAPI|SIGABRT|tunnel", ln, _re.I)]
        lines = full.splitlines()
        heads = [i for i, ln in enumerate(lines) if _re.search(r"GoLog.*(panic:|fatal error:|SIG[A-Z]+:)", ln)]
        print("\n=========== ПРИЧИНА ВЫЛЕТА (Go) ===========")
        for i in heads[:3]:
            print("\n".join(lines[max(0, i - 3):i + 25]))
            print("…")
        print("\n=========== ЖУРНАЛ ТУННЕЛЯ ПЕРЕД ВЫЛЕТОМ ===========")
        print("\n".join([h for h in hits if "goroutine" not in h and "created by" not in h][-80:]))
    if restarts:
        bad.append(f"приложение закрывалось {restarts} раз")
    if stuck >= 8:
        bad.append("эмулятор завис")
    print("\nИтог:", "всё в порядке" if not bad else "ОШИБКИ: " + "; ".join(bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
