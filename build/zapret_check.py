"""Проверка на GitHub: последняя сборка zapret (Flowseal) по-прежнему такая, какой её ждёт программа — архив .zip,
в нём bin/winws.exe и стратегии .bat. Если автор поменяет формат, это видно здесь, а не у человека («не скачалось»).
Программы из архива не запускаются (только список файлов и разбор стратегий)."""

import io
import os
import sys
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pult import dpi  # noqa: E402

rel = dpi.latest_release(dpi.ZAPRET_REPO)
names = [a.get("name", "") for a in rel.get("assets") or []]
print(f"Flowseal {rel.get('tag_name')} от {rel.get('published_at')}: файлы выпуска — {', '.join(names)}", flush=True)
url = dpi._pick_asset(rel, [r"\.zip$"]) or rel.get("zipball_url") or ""
print(f"Программа берёт: {url.rsplit('/', 1)[-1]}", flush=True)
data = urllib.request.urlopen(url, timeout=60).read()
zf = zipfile.ZipFile(io.BytesIO(data))
files = zf.namelist()
win = [f for f in files if f.replace("\\", "/").lower().endswith("bin/winws.exe")]
bats = [f for f in files if f.lower().endswith(".bat")]
print(f"В архиве {len(files)} файлов; winws.exe: {win or 'НЕТ'}; стратегий .bat: {len(bats)}", flush=True)
if not win:
    print("Что лежит в архиве:", *files[:90], sep="\n  ")
    bat = next((f for f in bats if "general" in f.lower()), bats[0] if bats else "")
    if bat:
        print(f"--- {bat} ---\n" + zf.read(bat).decode("utf-8", "replace")[:3000])
ok = bool(win) and len(bats) >= 3
print(("[OK]   " if ok else "[FAIL] ") + "Сборка zapret такая, какой её ждёт программа", flush=True)
sys.exit(0 if ok else 1)
