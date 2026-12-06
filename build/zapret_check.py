"""Проверка на GitHub: последняя сборка zapret (Flowseal) по-прежнему такая, какой её ждёт программа — архив .zip,
в нём bin/winws.exe или bin/winws2.exe (zapret2, с декабря 2026) и стратегии .bat, которые программа разбирает
(у каждой — параметры, а файлы, на которые они ссылаются, есть в архиве). Если автор поменяет формат, это видно
здесь, а не у человека («не скачалось»). Программы из архива не запускаются."""

import io
import os
import sys
import tempfile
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
tmp = tempfile.mkdtemp()
zp = os.path.join(tmp, "z.zip")
with open(zp, "wb") as f:
    f.write(data)
files = zipfile.ZipFile(io.BytesIO(data)).namelist()
try:
    root = dpi._extract(zp, os.path.join(tmp, "zapret"), dpi.ZAPRET_MARKERS)
except dpi.DpiError as exc:
    print("Что лежит в архиве:", *files[:90], sep="\n  ")
    print(f"[FAIL] Сборка zapret такая, какой её ждёт программа: {exc}", flush=True)
    sys.exit(1)
exe = "winws2.exe" if os.path.isfile(os.path.join(root, "bin", "winws2.exe")) else "winws.exe"
st = dpi.list_strategies(root)
missing = set()
for s in st:
    for a in s["args"]:
        for key in ("--hostlist=", "--ipset=", "--lua-init=@", "--dpi-desync-fake-tls=", "--dpi-desync-fake-quic="):
            if a.startswith(key):
                path = a[len(key):].lstrip("@")
                if os.path.isabs(path) and not os.path.isfile(path) and "-user" not in path:
                    missing.add(os.path.relpath(path, root))
print(f"Программа: {exe}; стратегий разобрано: {len(st)} ({', '.join(x['name'] for x in st[:6])}…)", flush=True)
if missing:
    print("Стратегии ссылаются на файлы, которых нет в архиве:", *sorted(missing)[:20], sep="\n  ")
ok = len(st) >= 3 and all(len(s["args"]) > 3 for s in st) and not missing
print(("[OK]   " if ok else "[FAIL] ") + "Сборка zapret такая, какой её ждёт программа", flush=True)
sys.exit(0 if ok else 1)
