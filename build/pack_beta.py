"""Архив беты для владельца: python3 build/pack_beta.py <папка программы> VedomyjVPN-Enigma-<версия>.zip

Внутри — папка VedomyjVPN/ (её ждёт «Обновить.bat»). Не попадают: data (подписки!), dist, Отчёты, кэши, служебные
папки сборки Android, ключ подписи APK; из bin — только README.txt (ядро программа скачивает сама).
"""
import os
import sys
import zipfile

src, out = sys.argv[1], sys.argv[2]
SKIP_TOP = {"data", "dist", ".github", "Отчёты"}
SKIP_ANY = {"__pycache__", ".gradle", ".idea", ".git", "node_modules", ".ruff_cache"}
SKIP_PATHS = {"android/build", "android/app/build", "android/app/libs", "android/keystore"}
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for root, dirs, files in os.walk(src):
        rel = os.path.relpath(root, src).replace(os.sep, "/")
        rel = "" if rel == "." else rel
        keep = []
        for d in sorted(dirs):
            p = f"{rel}/{d}" if rel else d
            if (not rel and d in SKIP_TOP) or d in SKIP_ANY or p in SKIP_PATHS:
                continue
            keep.append(d)
        dirs[:] = keep
        for f in sorted(files):
            p = f"{rel}/{f}" if rel else f
            if p.startswith("bin/") and f != "README.txt":
                continue
            if f.endswith((".pyc", ".class")) or p == ".gitignore":
                continue
            z.write(os.path.join(root, f), "VedomyjVPN/" + p)
