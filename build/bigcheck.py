"""Большая проверка Enigma: «этот выпуск можно отдавать людям?» — один запуск, один отчёт.

Четыре круга. Каждый запускается там, где он возможен; где невозможен — помечается «пропущено» с причиной
(пропуск — не ошибка, но в итоге видно, что именно не проверялось).
  code    — код: самопроверка программы, сверка ПК↔Android, версии, CRLF в .bat/.ps1, нет закрытых ключей
            и папки data в репозитории. Везде, за 1–2 минуты (сверка Android — если есть javac).
  lab     — лаборатория с «цензором» (build/censor_lab.py): только Linux, root и уже поставленный сервер
            (после build/server_check.py), то есть на GitHub.
  windows — функции Windows (field_check.py) и помощник администратора (build/admin_task_check.py): только Windows.
  field   — твоя настоящая сеть («Полная проверка», full_check.py): только по флагу --field, на своём компьютере.

Запуск:  python build/bigcheck.py                 — все круги, что возможны здесь (кроме field)
         --no-selftest / --no-android             — на GitHub эти части идут своими шагами
         python build/bigcheck.py --round code    — один круг (можно несколько через запятую)
         python build/bigcheck.py --field         — добавить круг «в поле»
Итог: bigcheck-report.txt (для человека) и bigcheck-report.json (для GitHub) в корне; код выхода 1, если есть красное.
В отчёте нет ссылок, ключей, адресов серверов: он проходит через фильтр, и это тоже проверяется.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

ROUNDS = ("code", "lab", "windows", "field")
TITLES = {"code": "1. Код", "lab": "2. Лаборатория с «цензором»", "windows": "3. Windows", "field": "4. В поле"}
ITEMS: list[dict] = []
LAB_IPS = ("10.231.", "10.232.", "11.22.33.44", "127.0.0.1", "0.0.0.0")


def add(rnd: str, name: str, status: str, detail: str = "", seconds: float = 0.0) -> None:
    """status: ok | fail | skip."""
    ITEMS.append({"round": rnd, "name": name, "status": status, "detail": detail, "seconds": round(seconds, 1)})
    mark = {"ok": "OK  ", "fail": "FAIL", "skip": "SKIP"}[status]
    print(f"[{mark}] {TITLES[rnd]} · {name}" + (f" — {detail}" if detail else ""), flush=True)


def run(cmd: list[str], timeout: int, cwd: str = ROOT, env: dict | None = None) -> tuple[int, str, float]:
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, env=env)
        return p.returncode, (p.stdout or "") + (p.stderr or ""), time.time() - t0
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"")
        out = out.decode("utf-8", "replace") if isinstance(out, bytes) else out
        return 124, out + f"\n(не уложилось в {timeout} с)", time.time() - t0
    except OSError as exc:
        return 127, str(exc), time.time() - t0


# ---------- фильтр секретов ----------

_LINK = re.compile(r"\b(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2?|tuic|anytls|awg|wireguard|socks5?)://\S+", re.I)
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_KEY = re.compile(r"\b(?:pbk|sid|password|pw|key|token|secret)=[^\s&#]+", re.I)


def scrub(text: str) -> str:
    text = _LINK.sub("<ссылка>", text)
    text = _UUID.sub("<ключ>", text)
    text = _KEY.sub(lambda m: m.group(0).split("=")[0] + "=<скрыто>", text)
    return _IPV4.sub(lambda m: m.group(0) if m.group(0).startswith(LAB_IPS) else "<адрес>", text)


def leaks(text: str) -> list[str]:
    found = []
    if _LINK.search(text):
        found.append("ссылка на сервер")
    if _UUID.search(text):
        found.append("ключ (UUID)")
    if any(not ip.startswith(LAB_IPS) for ip in _IPV4.findall(text)):
        found.append("адрес")
    return found


# ---------- круг 1: код ----------

def round_code() -> None:
    if "--no-selftest" in sys.argv:  # на GitHub самопроверка идёт отдельным шагом (там видны подробности ошибок)
        add("code", "Самопроверка программы", "skip", "отдельным шагом на GitHub")
    else:
        _selftest()
    if "--no-android" in sys.argv:
        add("code", "Android: ядро и сверка с ПК", "skip", "отдельной задачей на GitHub")
    else:
        _android()
    _static()


def _selftest() -> None:
    rc, out, sec = run([sys.executable, "-m", "pult.selftest", "--json"], 1800)
    try:
        rep = json.loads(out.strip().splitlines()[-1])
        failed = [r["name"] for r in rep["results"] if not r["ok"]]
        add("code", "Самопроверка программы", "fail" if failed else "ok",
            f"{rep['total'] - rep['failed']} из {rep['total']}" + (f"; ошибки: {'; '.join(failed[:5])}" if failed else ""),
            sec)
    except (ValueError, IndexError, KeyError):
        add("code", "Самопроверка программы", "fail", f"не запустилась (код {rc}): {out.strip()[-300:]}", sec)


def _android() -> None:
    if shutil.which("javac") and shutil.which("sh"):
        rc, out, sec = run(["sh", os.path.join(ROOT, "android", "coretest", "run.sh")], 1800)
        fails = [ln for ln in out.splitlines() if ln.startswith("[FAIL]")]
        m = re.search(r"Пройдено (\d+) из (\d+)", out)
        add("code", "Android: ядро и сверка с ПК", "ok" if rc == 0 and not fails else "fail",
            (f"{m.group(1)} из {m.group(2)}" if m else f"код {rc}") + (f"; {'; '.join(fails[:3])}" if fails else ""), sec)
    else:
        add("code", "Android: ядро и сверка с ПК", "skip", "нет javac — проверяется на GitHub")


def _static() -> None:
    from pult import APP_VERSION
    gradle = open(os.path.join(ROOT, "android", "app", "build.gradle"), encoding="utf-8").read()
    m = re.search(r"versionName\s+'([^']+)'", gradle)
    android = m.group(1) if m else "?"
    add("code", "Одна версия на ПК и Android", "ok" if android == APP_VERSION else "fail",
        f"ПК {APP_VERSION}, Android {android}")

    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    if not tracked:
        add("code", "Файлы репозитория", "skip", "это не копия git — проверка CRLF и секретов пропущена")
        return
    bad_crlf = []
    for f in tracked:
        if f.lower().endswith((".bat", ".cmd", ".ps1")):
            data = open(os.path.join(ROOT, f), "rb").read()
            if data.count(b"\n") != data.count(b"\r\n"):
                bad_crlf.append(f)
    add("code", "Переводы строк CRLF в .bat, .cmd, .ps1", "fail" if bad_crlf else "ok", ", ".join(bad_crlf[:5]))

    risky = [f for f in tracked if f.startswith("data/")
             or f.lower().endswith((".jks", ".keystore", ".pem", ".p12", ".pfx", ".env"))]
    keys = []
    for f in tracked:
        if f.lower().endswith((".png", ".ico", ".jpg", ".webp", ".zip", ".jar", ".exe", ".dll", ".sys", ".bin")):
            continue
        try:
            text = open(os.path.join(ROOT, f), encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for m in re.finditer(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----", text):
            # образцы в коде проверок допускаются только как строка-заготовка без тела ключа
            tail = text[m.end():m.end() + 80].strip()
            if len(re.sub(r"[^A-Za-z0-9+/=]", "", tail)) > 40:
                keys.append(f)
                break
    add("code", "В репозитории нет папки data, ключей подписи и закрытых ключей",
        "fail" if risky or keys else "ok", ", ".join((risky + keys)[:5]))


# ---------- круг 2: лаборатория ----------

def round_lab(quick: bool) -> None:
    if platform.system() != "Linux":
        add("lab", "Лаборатория с «цензором»", "skip", "только Linux (на GitHub)")
        return
    if os.geteuid() != 0:
        add("lab", "Лаборатория с «цензором»", "skip", "нужен root: sudo python3 build/bigcheck.py --round lab")
        return
    if not os.path.exists("/usr/local/bin/xray") or not os.path.exists("/usr/local/etc/xray/config.json"):
        add("lab", "Лаборатория с «цензором»", "skip", "сервер не поставлен — сначала sudo python3 build/server_check.py")
        return
    cmd = [sys.executable, os.path.join(ROOT, "build", "censor_lab.py")] + (["--quick"] if quick else [])
    rc, out, sec = run(cmd, 2400)
    for ln in out.splitlines():
        m = re.match(r"\[(OK|FAIL|INFO)\] (.+)", ln)
        if m:
            name, _, detail = m.group(2).partition(" — ")
            add("lab", name, {"OK": "ok", "FAIL": "fail", "INFO": "skip"}[m.group(1)], detail)
    if rc not in (0, 1):
        add("lab", "Лаборатория отработала до конца", "fail", f"код {rc}: {out.strip()[-300:]}", sec)


# ---------- круг 3: Windows ----------

def round_windows() -> None:
    if os.name != "nt":
        add("windows", "Функции Windows", "skip", "только Windows (на GitHub — windows-latest)")
        return
    rc, out, sec = run([sys.executable, os.path.join(ROOT, "field_check.py")], 1800)
    fails = [ln for ln in out.splitlines() if "[FAIL]" in ln or "[ОШИБКА]" in ln]
    add("windows", "Функции Windows (field_check)", "ok" if rc == 0 and not fails else "fail",
        "; ".join(f.strip() for f in fails[:3]) or f"код {rc}", sec)
    rc, out, sec = run([sys.executable, os.path.join(ROOT, "build", "admin_task_check.py")], 900)
    add("windows", "Помощник с правами администратора", "ok" if rc == 0 else "fail", out.strip().splitlines()[-1:][0]
        if out.strip() else f"код {rc}", sec)


# ---------- круг 4: в поле ----------

def round_field() -> None:
    rc, out, sec = run([sys.executable, os.path.join(ROOT, "full_check.py")], 3600)
    add("field", "Полная проверка на этой сети", "ok" if rc == 0 else "fail",
        "отчёт — в папке «Отчёты»" if rc == 0 else f"код {rc}", sec)


# ---------- итог ----------

def report() -> int:
    from pult import APP_VERSION
    counts = {s: sum(1 for i in ITEMS if i["status"] == s) for s in ("ok", "fail", "skip")}
    verdict = "МОЖНО ОТДАВАТЬ" if not counts["fail"] else "НЕЛЬЗЯ ОТДАВАТЬ"
    lines = [f"Большая проверка Enigma {APP_VERSION} — {time.strftime('%Y-%m-%d %H:%M')}",
             f"Итог: {verdict} (зелёных {counts['ok']}, красных {counts['fail']}, пропущено {counts['skip']})", ""]
    for rnd in ROUNDS:
        items = [i for i in ITEMS if i["round"] == rnd]
        if not items:
            continue
        lines.append(TITLES[rnd])
        for i in items:
            mark = {"ok": "  ✓", "fail": "  ✗", "skip": "  –"}[i["status"]]
            lines.append(f"{mark} {i['name']}" + (f" — {i['detail']}" if i["detail"] else ""))
        lines.append("")
    text = scrub("\n".join(lines))
    leaked = leaks(text)
    if leaked:  # фильтр не справился — отчёт не пишем как есть
        text += "\n  ✗ В отчёте нашлись секреты после фильтра: " + ", ".join(leaked) + "\n"
        counts["fail"] += 1
    with open(os.path.join(ROOT, "bigcheck-report.txt"), "w", encoding="utf-8") as f:
        f.write(text)
    data = {"version": APP_VERSION, "verdict": "ok" if not counts["fail"] else "fail", "counts": counts,
            "items": json.loads(scrub(json.dumps(ITEMS, ensure_ascii=False)))}
    with open(os.path.join(ROOT, "bigcheck-report.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n```\n" + text + "\n```\n")
    print("\n" + text)
    return 1 if counts["fail"] else 0


def self_test_scrub() -> None:
    """Фильтр секретов сам проверяется на образце: если он что-то пропускает, отчёту верить нельзя."""
    sample = ("vless://11111111-2222-4333-8444-555555555555@203.0.113.7:443?pbk=AbC&sid=1a#x "
              "сервер 198.51.100.4, лаборатория 10.231.0.1")
    out = scrub(sample)
    ok = not leaks(out) and "10.231.0.1" in out
    add("code", "Фильтр секретов в отчёте", "ok" if ok else "fail", "" if ok else "пропускает секреты")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    want = list(ROUNDS[:3])
    if "--round" in sys.argv:
        want = [r.strip() for r in sys.argv[sys.argv.index("--round") + 1].split(",") if r.strip() in ROUNDS]
    if "--field" in sys.argv and "field" not in want:
        want.append("field")
    quick = "--quick" in sys.argv
    if "code" in want:
        self_test_scrub()
        round_code()
    if "lab" in want:
        round_lab(quick)
    if "windows" in want:
        round_windows()
    if "field" in want:
        round_field()
    return report()


if __name__ == "__main__":
    sys.exit(main())
