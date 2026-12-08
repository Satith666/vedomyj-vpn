"""Файлы выпуска для Telegram (запускает GitHub Actions — workflow «Выпуск»).

python build/release_files.py key <папка программы>
    вписать открытый ключ (из секрета RELEASE_KEY) в pult/update.py этой папки: собранная программа будет
    ставить только обновления, подписанные этим ключом. Без секрета — ничего не меняет.
python build/release_files.py update <папка программы> <папка для файлов>
    файл обновления Enigma-<версия>-update.zip (подписан ключом RELEASE_KEY, если он есть).
python build/release_files.py post <папка для файлов> [версия телефона]
    telegram-post.txt — готовый текст поста для канала.
python build/release_files.py lists <папка с geosite.dat и geoip.dat> <папка для файлов> [источник]
    1.34: файл списков сайтов Enigma-lists-<дата>.zip (подписан ключом RELEASE_KEY, если он есть)
    и lists-post.txt — текст поста. Собирает раз в неделю workflow «Списки сайтов».

Закрытый ключ берётся только из переменной окружения RELEASE_KEY и никуда не записывается.
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from changelog_notes import PATH as CHANGELOG, plain, section  # noqa: E402
from pult import APP_VERSION, geofile, update  # noqa: E402


def release_key() -> dict | None:
    raw = os.environ.get("RELEASE_KEY", "").strip()
    if not raw:
        return None
    k = json.loads(raw)
    return {"n": int(k["n"]), "e": int(k.get("e", 65537)), "d": int(k["d"])}


def inject_key(app_dir: str) -> bool:
    key = release_key()
    if not key:
        print("RELEASE_KEY не задан — сборка без проверки подписи обновлений.")
        return False
    path = os.path.join(app_dir, "pult", "update.py")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    new, n = re.subn(r"^PUBLIC_KEY: dict = \{\}$", f'PUBLIC_KEY: dict = {{"n": {key["n"]}, "e": {key["e"]}}}', text,
                     flags=re.M)
    if n != 1:
        raise SystemExit("В pult/update.py не найдено место для открытого ключа.")
    with open(path, "w", encoding="utf-8") as f:
        f.write(new)
    # 1.34: и в приложение для телефона — оно тоже проверяет подпись файлов из канала (списки сайтов)
    java = os.path.join(app_dir, "android", "app", "src", "main", "java", "com", "pultvpn", "app", "core", "Update.java")
    if os.path.isfile(java):
        with open(java, encoding="utf-8") as f:
            text = f.read()
        new, n = re.subn(r'^(    public static String PUBLIC_N = )"";$', rf'\1"{key["n"]}";', text, flags=re.M)
        if n != 1:
            raise SystemExit("В Update.java не найдено место для открытого ключа.")
        with open(java, "w", encoding="utf-8") as f:
            f.write(new)
    print(f"Открытый ключ вписан ({key['n'].bit_length()} бит).")
    return True


def notes_for(version: str) -> str:
    with open(CHANGELOG, encoding="utf-8") as f:
        return section(f.read(), version)


def make_update(app_dir: str, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f"{update.FILE_PREFIX}{APP_VERSION}{update.FILE_SUFFIX}")
    key = release_key()
    m = update.make_package(app_dir, out, APP_VERSION, plain(notes_for(APP_VERSION)), key,
                            skip=("dist", "android", "build", ".github", "Создать ключи.bat", "VedomyjVPN.exe"))
    print(f"{os.path.basename(out)}: {m['size'] // 1024} КБ программы, подпись: {'да' if key else 'нет'}")
    return out


def short_points(md: str, limit: int = 5) -> list[str]:
    """Главные пункты «что нового»: жирное начало пункта, без хвоста."""
    out = []
    for line in md.splitlines():
        m = re.match(r"^[-*]\s+\*\*(.+?)\*\*", line.strip())
        if m:
            out.append(m.group(1).rstrip(".:"))
        if len(out) >= limit:
            break
    return out


def post_text(version: str, android: str = "") -> str:
    points = short_points(notes_for(version)) or [plain(notes_for(version), 300)]
    lines = [f"Enigma {version}" + (f" · Android {android}" if android else ""), ""]
    lines += [f"— {p}" for p in points]
    lines += ["",
              "Компьютер (Windows 10/11):",
              f"• уже стоит — скачай Enigma-{version}-update.zip, программа сама предложит установить "
              "(версия 1.33 — «Обновления» → «Выбрать файл…»);",
              f"• первый раз — Enigma-{version}-setup.exe.",
              "Телефон: APK ставится поверх старого.",
              "",
              "Настройки и подписки при обновлении сохраняются."]
    return "\n".join(lines) + "\n"


def make_lists(src_dir: str, out_dir: str, source: str = "runetfreedom/russia-v2ray-rules-dat") -> str:
    import time
    os.makedirs(out_dir, exist_ok=True)
    date = time.strftime("%Y-%m-%d", time.gmtime())
    out = os.path.join(out_dir, geofile.file_name(date))
    key = release_key()
    m = geofile.make_package(src_dir, out, date, source, key)
    size = sum(x["size"] for x in m["files"].values())
    print(f"{os.path.basename(out)}: {size // 1024} КБ списков, подпись: {'да' if key else 'нет'}")
    with open(os.path.join(out_dir, "lists-post.txt"), "w", encoding="utf-8") as f:
        f.write(lists_post(date))
    return out


def lists_post(date: str) -> str:
    return "\n".join([
        f"Списки заблокированных сайтов от {date}",
        "",
        "Для тех, у кого списки не обновляются сами (не открывается GitHub).",
        f"Компьютер: скачай {geofile.file_name(date)} — Enigma сама найдёт его в «Загрузках»: «Обновления» → «Поставить».",
        "Телефон: открой файл в Telegram → «Открыть с помощью» → Enigma.",
        "",
        "Если списки и так обновляются сами — ничего делать не нужно.",
    ]) + "\n"


def main() -> int:
    for stream in (sys.stdout, sys.stderr):  # консоль Windows бывает не в UTF-8 — русский текст не должен ронять
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    cmd = sys.argv[1]
    if cmd == "key":
        inject_key(sys.argv[2])
    elif cmd == "update":
        make_update(sys.argv[2], sys.argv[3])
    elif cmd == "lists":
        if len(sys.argv) < 4:
            print(__doc__)
            return 2
        make_lists(sys.argv[2], sys.argv[3], *(sys.argv[4:5]))
    elif cmd == "post":
        out = os.path.join(sys.argv[2], "telegram-post.txt")
        os.makedirs(sys.argv[2], exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(post_text(APP_VERSION, sys.argv[3] if len(sys.argv) > 3 else ""))
        print(open(out, encoding="utf-8").read())
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
