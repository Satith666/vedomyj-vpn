"""Проверка Enigma «как на телефоне». Запуск: «Проверка как на телефоне.bat» (или python phone_check.py).

Запускает на этом компьютере настоящий Android (эмулятор от Google), ставит в него APK Enigma из «Загрузок» и
даёт приложению пройти автопроверку: подписка или ключи → все серверы → подключение VPN → обход замедлений →
полная проверка (звенья, скорость, WARP) → ошибки программы и вылеты. Отчёт — файлом на Рабочем столе.

Первый запуск скачивает ~3 ГБ (Java, инструменты Android, образ Android) в %LOCALAPPDATA%\\EnigmaPhoneTest
и идёт 15–30 минут; следующие — 5–10 минут. Нужна включённая виртуализация (VT-x / AMD-V) в BIOS.
Проверка идёт в сети этого компьютера — как телефон на том же Wi-Fi. Мобильную сеть оператора она не повторяет.

Ключи:
  --key=…    ключ enigma:// или ссылка подписки (без него программа спросит)
  --apk=…    путь к APK (по умолчанию — самый новый Enigma-*.apk в «Загрузках»)
  --show     показать окно эмулятора (по умолчанию работает без окна)
  --keep     не выключать эмулятор в конце
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

PKG = "com.vedomyj.vpn"
ACTIVITY = f"{PKG}/com.pultvpn.app.phone.MainActivity"
FILES = f"/sdcard/Android/data/{PKG}/files"
IMAGE = "system-images;android-34;google_apis;x86_64"
AVD = "enigma_check"
REPO_XML = "https://dl.google.com/android/repository/repository2-3.xml"
JRE_API = ("https://api.adoptium.net/v3/assets/latest/17/hotspot?architecture=x64&image_type=jre"
           "&os=windows&vendor=eclipse")
BASE = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "EnigmaPhoneTest")
SDK = os.path.join(BASE, "sdk")
WIN = os.name == "nt"


def say(text: str = "") -> None:
    print(text, flush=True)


def fail(text: str) -> None:
    say("")
    say("ОШИБКА: " + text)
    raise SystemExit(1)


# ---------- скачивание ----------

def _open(url: str, timeout: float = 60):
    req = urllib.request.Request(url, headers={"User-Agent": "Enigma-phone-check"})
    return urllib.request.urlopen(req, timeout=timeout)


def download(url: str, path: str, what: str, sha1: str = "", sha256: str = "") -> None:
    if os.path.isfile(path) and _hash_ok(path, sha1, sha256):
        return
    say(f"Скачиваю {what}…")
    tmp = path + ".part"
    h1, h256 = hashlib.sha1(), hashlib.sha256()
    with _open(url, 120) as resp, open(tmp, "wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        got, shown = 0, -1
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
            h1.update(chunk)
            h256.update(chunk)
            got += len(chunk)
            if total:
                pct = got * 100 // total
                if pct // 10 != shown:
                    shown = pct // 10
                    say(f"   {pct}% ({got >> 20} из {total >> 20} МБ)")
    if (sha1 and h1.hexdigest() != sha1.lower()) or (sha256 and h256.hexdigest() != sha256.lower()):
        os.remove(tmp)
        fail(f"{what}: скачанный файл не совпал с контрольной суммой — попробуй ещё раз.")
    os.replace(tmp, path)


def _hash_ok(path: str, sha1: str, sha256: str) -> bool:
    if not sha1 and not sha256:
        return True
    h = hashlib.sha1() if sha1 else hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest() == (sha1 or sha256).lower()


def unzip(path: str, dest: str) -> None:
    with zipfile.ZipFile(path) as z:
        z.extractall(dest)


# ---------- Java и инструменты Android ----------

def ensure_java() -> str:
    jre = os.path.join(BASE, "jre")
    java = _find(jre, "java.exe" if WIN else "java")
    if java:
        return os.path.dirname(os.path.dirname(java))
    with _open(JRE_API) as resp:
        info = json.load(resp)[0]["binary"]["package"]
    z = os.path.join(BASE, "jre.zip")
    download(info["link"], z, "Java (нужна инструментам Android)", sha256=info.get("checksum", ""))
    shutil.rmtree(jre, ignore_errors=True)
    unzip(z, jre)
    java = _find(jre, "java.exe" if WIN else "java")
    if not java:
        fail("Java не распаковалась.")
    return os.path.dirname(os.path.dirname(java))


def _find(root: str, name: str) -> str:
    if not os.path.isdir(root):
        return ""
    for d, _dirs, files in os.walk(root):
        if name in files and os.path.basename(d) == "bin":
            return os.path.join(d, name)
    return ""


def cmdline_tools_url(xml_text: str, host: str = "windows") -> tuple[str, str]:
    """Из каталога Google — адрес и sha1 свежих «cmdline-tools;latest» для этой системы."""
    root = ET.fromstring(xml_text)
    for pkg in root.iter():
        if pkg.tag.endswith("remotePackage") and pkg.get("path") == "cmdline-tools;latest":
            for arc in pkg.iter():
                if not arc.tag.endswith("archive"):
                    continue
                os_el = next((c for c in arc.iter() if c.tag.endswith("host-os")), None)
                if os_el is not None and os_el.text != host:
                    continue
                url = next((c.text for c in arc.iter() if c.tag.endswith("url")), "")
                sha = next((c.text for c in arc.iter() if c.tag.endswith("checksum")), "")
                if url:
                    return "https://dl.google.com/android/repository/" + url, sha or ""
    raise ValueError("в каталоге Google нет cmdline-tools")


def ensure_sdk(env: dict) -> None:
    sdkm = os.path.join(SDK, "cmdline-tools", "latest", "bin", "sdkmanager.bat" if WIN else "sdkmanager")
    if not os.path.isfile(sdkm):
        with _open(REPO_XML) as resp:
            url, sha1 = cmdline_tools_url(resp.read().decode("utf-8", "replace"), "windows" if WIN else "linux")
        z = os.path.join(BASE, "cmdline-tools.zip")
        download(url, z, "инструменты Android", sha1=sha1)
        tmp = tempfile.mkdtemp(dir=BASE)
        unzip(z, tmp)
        dest = os.path.join(SDK, "cmdline-tools", "latest")
        shutil.rmtree(dest, ignore_errors=True)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.move(os.path.join(tmp, "cmdline-tools"), dest)
        shutil.rmtree(tmp, ignore_errors=True)
    need = [p for p in ("platform-tools", "emulator", IMAGE)
            if not os.path.isdir(os.path.join(SDK, *p.split(";")))]
    if need:
        say("Скачиваю Android для ПК (эмулятор и образ системы, ~2 ГБ) — это самый долгий шаг…")
        run([sdkm, f"--sdk_root={SDK}", "--licenses"], env, stdin="y\n" * 30, quiet=True)
        # вывод — прямо в окно: видно ход скачивания и, если что, причину (sdkmanager часто «молча» выходит с 0)
        p = subprocess.Popen(bat_cmd([sdkm, f"--sdk_root={SDK}", "--channel=0", *need]), env=env, stdin=subprocess.PIPE,
                             text=True)
        try:
            p.communicate("y\n" * 30, timeout=7200)
        except subprocess.TimeoutExpired:
            p.kill()
            fail("скачивание Android идёт больше 2 часов — проверь интернет и запусти ещё раз.")
        still = [x for x in need if not os.path.isdir(os.path.join(SDK, *x.split(";")))]
        if still:
            fail("не скачалось: " + ", ".join(still) + ". Смотри строки выше. Если там ошибки связи с Google — "
                 "включи Enigma на ПК и запусти проверку ещё раз (уже скачанное не качается заново).")


def bat_cmd(cmd: list):
    """Для .bat в Windows: каждое слово в кавычках. Иначе cmd режет «system-images;android-34;…» по «;» —
    и sdkmanager видит четыре несуществующих пакета."""
    if WIN and str(cmd[0]).lower().endswith(".bat"):
        inner = " ".join('"' + str(a).replace('"', '') + '"' for a in cmd)
        return 'cmd.exe /d /s /c "' + inner + '"'  # /s: cmd снимает ровно внешние кавычки, остальные не трогает
    return cmd


def run(cmd: list, env: dict, stdin: str = "", quiet: bool = False, timeout: float = 3600) -> subprocess.CompletedProcess:
    r = subprocess.run(bat_cmd(cmd), input=stdin, env=env, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, shell=False)
    if not quiet and r.returncode != 0:
        say((r.stdout + r.stderr)[-1500:])
    return r


# ---------- эмулятор ----------

def tool(*parts: str) -> str:
    p = os.path.join(SDK, *parts)
    return p + (".exe" if WIN and not p.endswith(".bat") else "")


def adb(env: dict, *args: str, timeout: float = 120) -> str:
    r = subprocess.run([tool("platform-tools", "adb"), *args], env=env, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    return (r.stdout or "") + (r.stderr or "")


def ensure_avd(env: dict) -> None:
    avd_dir = os.path.join(BASE, "avd")
    env["ANDROID_AVD_HOME"] = avd_dir
    if os.path.isfile(os.path.join(avd_dir, AVD + ".ini")):
        return
    os.makedirs(avd_dir, exist_ok=True)
    avdm = os.path.join(SDK, "cmdline-tools", "latest", "bin", "avdmanager.bat" if WIN else "avdmanager")
    if not os.path.isdir(os.path.join(SDK, *IMAGE.split(";"))):
        fail("нет образа Android (" + IMAGE + ") — он не скачался. Запусти проверку ещё раз.")
    r = run([avdm, "create", "avd", "-n", AVD, "-k", IMAGE, "-d", "pixel_6", "--force"], env, stdin="no\n")
    if r.returncode != 0 or not os.path.isfile(os.path.join(avd_dir, AVD + ".ini")):
        fail("не создался виртуальный телефон.")


AEHD_PKG = "extras;google;Android_Emulator_Hypervisor_Driver"


def accel_check(env: dict) -> subprocess.CompletedProcess:
    return subprocess.run([tool("emulator", "emulator"), "-accel-check"], env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def install_aehd(env: dict) -> bool:
    """Драйвер виртуализации для эмулятора от Google (AEHD): скачать через sdkmanager и поставить с правами
    администратора (Windows спросит разрешение). True — поставился."""
    say("")
    say("Эмулятору нужен драйвер виртуализации от Google. Ставлю его — Windows спросит разрешение (нажми «Да»).")
    sdkm = os.path.join(SDK, "cmdline-tools", "latest", "bin", "sdkmanager.bat")
    p = subprocess.Popen(bat_cmd([sdkm, f"--sdk_root={SDK}", AEHD_PKG]), env=env, stdin=subprocess.PIPE, text=True)
    p.communicate("y\n" * 10, timeout=1800)
    inst = os.path.join(SDK, "extras", "google", "Android_Emulator_Hypervisor_Driver", "silent_install.bat")
    if not os.path.isfile(inst):
        say("Драйвер не скачался.")
        return False
    d = os.path.dirname(inst).replace("'", "''")
    ps = ("$p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c cd /d \"" + d + "\" && silent_install.bat' "
          "-Verb RunAs -Wait -PassThru; exit $p.ExitCode")
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps], capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    say((r.stdout + r.stderr).strip()[-400:])
    return accel_check(env).returncode == 0


def start_emulator(env: dict, show: bool) -> subprocess.Popen:
    acc = accel_check(env)
    if acc.returncode != 0 and WIN and "driver is not installed" in (acc.stdout + acc.stderr):
        if install_aehd(env):
            acc = accel_check(env)
    if acc.returncode != 0:
        fail("эмулятору нужна аппаратная виртуализация, а она выключена или занята.\n"
             + (acc.stdout + acc.stderr).strip()[-600:]
             + "\nЧто сделать (один раз):\n"
               "  1) Пуск → «Включение или отключение компонентов Windows» → поставь галочку "
               "«Платформа низкоуровневой оболочки Windows» (Windows Hypervisor Platform) → ОК → перезагрузи ПК.\n"
               "  2) Если не помогло — включи виртуализацию в BIOS: Intel VT-x (Virtualization Technology) "
               "или AMD SVM Mode. В диспетчере задач → Производительность → ЦП видно «Виртуализация: Включено/Отключено».\n"
               "Потом запусти проверку ещё раз — скачанное заново не качается.")
    say("Запускаю виртуальный телефон…")
    args = [tool("emulator", "emulator"), "-avd", AVD, "-no-audio", "-no-boot-anim", "-no-snapshot",
            "-gpu", "swiftshader_indirect", "-netdelay", "none", "-netspeed", "full"]
    if not show:
        args.append("-no-window")
    proc = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    adb(env, "wait-for-device", timeout=600)
    for _ in range(300):
        if adb(env, "shell", "getprop", "sys.boot_completed").strip() == "1":
            break
        if proc.poll() is not None:
            fail("эмулятор закрылся при запуске.")
        time.sleep(2)
    else:
        fail("виртуальный телефон не загрузился за 10 минут.")
    adb(env, "shell", "input", "keyevent", "82")
    adb(env, "shell", "wm", "dismiss-keyguard")
    adb(env, "shell", "settings", "put", "global", "window_animation_scale", "0")
    return proc


# ---------- APK и проверка ----------

def downloads_dir() -> str:
    if WIN:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                v = winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E467B}")[0]
                return os.path.expandvars(v)
        except OSError:
            pass
    return os.path.join(os.path.expanduser("~"), "Downloads")


def pick_apk(folder: str) -> str:
    """Самый новый Enigma-*.apk: для эмулятора подходит общий или x86_64 (не arm-сборки)."""
    best, best_t = "", 0.0
    try:
        names = os.listdir(folder)
    except OSError:
        return ""
    for n in names:
        low = n.lower()
        if not (low.startswith("enigma") and low.endswith(".apk")) or "arm64" in low or "arm32" in low:
            continue
        t = os.path.getmtime(os.path.join(folder, n))
        if t > best_t:
            best, best_t = os.path.join(folder, n), t
    return best


def autotest(env: dict, key: str) -> str:
    adb(env, "shell", "am", "start", "-n", ACTIVITY)
    for _ in range(30):
        if "No such file" not in adb(env, "shell", "ls", FILES):
            break
        time.sleep(1)
    adb(env, "shell", "rm", "-f", f"{FILES}/autotest-report.txt", f"{FILES}/autotest-report.json",
        f"{FILES}/autotest-progress.txt")
    req = os.path.join(BASE, "autotest.json")
    with open(req, "w", encoding="utf-8") as f:
        json.dump({"key": key if not key.startswith(("vless://", "vmess://", "trojan://", "ss://", "hy2://")) else "",
                   "links": key if key.startswith(("vless://", "vmess://", "trojan://", "ss://", "hy2://")) else ""}, f)
    out = adb(env, "push", req, f"{FILES}/autotest.json")
    os.remove(req)
    if "error" in out.lower():
        fail("не удалось передать заказ проверки в телефон: " + out.strip()[-300:])
    adb(env, "shell", "am", "force-stop", PKG)
    adb(env, "shell", "am", "start", "-n", ACTIVITY)
    say("Приложение проверяет себя (до 25 минут):")
    last, started = "", time.time()
    while time.time() - started < 1500:
        prog = adb(env, "shell", "cat", f"{FILES}/autotest-progress.txt").strip()
        if prog and prog != last and "No such file" not in prog:
            say("   " + prog)
            last = prog
        if prog == "Готово":
            break
        if adb(env, "shell", "pidof", PKG).strip() == "" and time.time() - started > 20:
            say("   приложение закрылось (вылет) — перезапускаю и жду отчёт")
            adb(env, "shell", "am", "start", "-n", ACTIVITY)
        time.sleep(3)
    report = adb(env, "shell", "cat", f"{FILES}/autotest-report.txt")
    if "No such file" in report:
        report = "Приложение не успело написать отчёт (возможно, вылетело).\n"
    return report


def crashes(env: dict) -> str:
    out = adb(env, "logcat", "-d", "-b", "crash")
    return out.strip() if PKG in out or "FATAL" in out else ""


def pc_note() -> str:
    """1.39.3: что на самом компьютере может исказить проверку: эмулятор ходит в интернет через сеть ПК, поэтому
    включённый VPN компьютера (свой TUN, Twingate и т.п.) меняет итог прямых проверок «без VPN»."""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from pult import conflicts
        names = sorted({conflicts.VPN_EXES[p["name"]] for p in conflicts.processes(tuple(conflicts.VPN_EXES))})
        own = conflicts._ps("Get-NetAdapter -Name 'VedomyjVPN' -ErrorAction SilentlyContinue | "
                            "Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.Name }").strip()
        other = conflicts.vpn_adapters()
    except Exception:  # noqa: BLE001 — заметка необязательна
        return ""
    lines = []
    if own:
        lines.append("Enigma на этом ПК включена в режиме TUN — интернет эмулятора шёл через VPN компьютера.")
    if names or other:
        lines.append("На этом ПК работают другие VPN или похожие программы: " + ", ".join(names or other) + ".")
    if not lines:
        return ""
    return ("ВНИМАНИЕ (компьютер):\n" + "\n".join("  " + x for x in lines)
            + "\n  Проверки «без VPN» в отчёте — про сеть компьютера с ними. Для честной проверки сети выключи их и запусти снова.\n\n")


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    opts = {a.split("=", 1)[0]: (a.split("=", 1)[1] if "=" in a else "1") for a in argv if a.startswith("--")}
    os.makedirs(BASE, exist_ok=True)
    say("Проверка Enigma «как на телефоне»: настоящий Android на этом ПК.")
    say("")
    apk = opts.get("--apk") or pick_apk(downloads_dir())
    if not apk or not os.path.isfile(apk):
        fail("в «Загрузках» нет Enigma-*.apk — скачай APK (общий, не arm64) и запусти ещё раз.")
    say("APK: " + os.path.basename(apk))
    key = opts.get("--key", "")
    if not key:
        say("Вставь ключ enigma:// или ссылку подписки (или длинный ключ vless://…) и нажми Enter.")
        say("Пусто + Enter — проверить без серверов (только само приложение):")
        try:
            key = input("> ").strip()
        except EOFError:
            key = ""
    env = dict(os.environ)
    java_home = ensure_java()
    env.update({"JAVA_HOME": java_home, "ANDROID_SDK_ROOT": SDK, "ANDROID_HOME": SDK,
                "PATH": os.path.join(java_home, "bin") + os.pathsep + env.get("PATH", "")})
    ensure_sdk(env)
    ensure_avd(env)
    proc = start_emulator(env, "--show" in opts)
    try:
        say("Ставлю APK…")
        out = adb(env, "install", "-r", "-g", apk, timeout=600)
        if "Success" not in out:
            adb(env, "uninstall", PKG)
            out = adb(env, "install", "-g", apk, timeout=600)
            if "Success" not in out:
                fail("APK не встал: " + out.strip()[-400:])
        adb(env, "shell", "appops", "set", PKG, "ACTIVATE_VPN", "allow")  # VPN без окна «Разрешить»
        adb(env, "logcat", "-b", "crash", "-c")
        report = autotest(env, key)
        crash = crashes(env)
        text = pc_note() + report + ("\n\n--- вылеты приложения (Android) ---\n" + crash if crash else "\n\nВылетов приложения не было.")
        if key:
            text = text.replace(key, "<ключ>")
        desk = os.path.join(os.path.expanduser("~"), "Desktop")
        if not os.path.isdir(desk):
            desk = BASE
        path = os.path.join(desk, "Enigma — проверка телефона " + time.strftime("%Y-%m-%d %H-%M") + ".txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        say("")
        say(text[:6000])
        say("")
        say("Отчёт сохранён: " + path)
        say("Пришли этот файл в чат — по нему видно, что сломалось.")
    finally:
        if "--keep" not in opts:
            adb(env, "emu", "kill")
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        say("Остановлено.")
        sys.exit(1)
    except SystemExit:
        raise
    except Exception as exc:  # понятная строка вместо трассировки
        say(f"ОШИБКА: {type(exc).__name__}: {exc}")
        sys.exit(1)
