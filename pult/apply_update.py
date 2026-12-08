"""Установка обновления: и скачанного программой (при запуске), и из архива через «Обновить.bat».

Только стандартная библиотека и без импорта остальной программы: main.py загружает этот файл напрямую,
до того как прочитает код программы, чтобы новая версия запустилась целиком новой. «Обновить.bat» берёт
этот файл из самого архива — так обновление всегда ставится по правилам новой версии.

1.35 — установка «всё или ничего»:
- каждый новый файл .py сначала проверяется (компилируется в памяти) — битый архив ничего не тронет;
- все файлы сначала пишутся рядом временными, потом подменяются; не вышло хоть с одним (файл занят
  антивирусом) — все уже подменённые возвращаются как были: программа не остаётся «наполовину новой»;
- файлы кода, которых в новой версии больше нет (pult, ui), удаляются — старые модули не мешают новым;
- старые скомпилированные копии (__pycache__) удаляются.
"""

from __future__ import annotations

import json
import os
import shutil
import time

KEEP = ("data", "bin", "python", ".git", "__pycache__")   # это из архива не берём и в программе не трогаем
# папки целиком из архива: лишние файлы в них удаляются — только если в архиве эта папка полная (есть главные файлы)
MANAGED = {"pult": ("pult/__init__.py", "pult/engine.py"), "ui": ("ui/index.html", "ui/app.js")}


class InstallError(RuntimeError):
    pass


def _rel_ok(rel: str) -> str | None:
    rel = rel.replace("\\", "/")
    parts = [p for p in rel.split("/") if p]
    if not parts or parts[0] in KEEP or "__pycache__" in parts or any(p in ("..", ".") for p in parts) \
            or ":" in parts[0]:
        return None
    return "/".join(parts)


def _replace(src: str, dst: str, tries: int = 15) -> None:
    """os.replace с повтором: в Windows файл бывает занят на секунду (антивирус, индексатор)."""
    for i in range(tries):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.2)


def replace_files(app_dir: str, items: list, managed=MANAGED) -> int:
    """items — [(путь внутри программы через «/», содержимое bytes)]. Возвращает число файлов.
    Ошибка — InstallError, и программа остаётся прежней."""
    app_dir = os.path.abspath(app_dir)
    files = {}
    for rel, data in items:
        rel = _rel_ok(rel)
        if rel is None:
            continue
        target = os.path.normpath(os.path.join(app_dir, *rel.split("/")))
        if os.path.commonpath([target, app_dir]) != app_dir:
            continue
        files[rel] = (target, data)
    if not any(rel.startswith("pult/") for rel in files):
        raise InstallError("в архиве нет файлов программы")
    for rel, (_target, data) in files.items():  # битый файл — ещё до того, как что-то тронуто
        if rel.endswith(".py"):
            try:
                compile(data, rel, "exec")
            except (SyntaxError, ValueError) as exc:
                raise InstallError(f"файл {rel} в архиве повреждён ({exc.__class__.__name__})") from None
    temps, done, backup = {}, [], {}
    try:
        for rel, (target, data) in files.items():
            os.makedirs(os.path.dirname(target), exist_ok=True)
            tmp = os.path.join(os.path.dirname(target), f".upd-{os.getpid()}-{len(temps)}")
            with open(tmp, "wb") as f:
                f.write(data)
            temps[rel] = tmp
        for rel, (target, _data) in files.items():
            if os.path.isfile(target):
                with open(target, "rb") as f:
                    backup[rel] = f.read()
            else:
                backup[rel] = None
            _replace(temps.pop(rel), target)
            done.append(rel)
    except OSError as exc:
        for rel in done:  # вернуть уже подменённые файлы
            target = files[rel][0]
            try:
                if backup[rel] is None:
                    os.remove(target)
                else:
                    with open(target, "wb") as f:
                        f.write(backup[rel])
            except OSError:
                pass
        name = getattr(exc, "filename", "") or ""
        raise InstallError(f"не удалось заменить файл {os.path.basename(str(name)) or '?'} ({exc.strerror or exc}) — "
                           "всё вернул как было") from None
    finally:
        for tmp in temps.values():
            try:
                os.remove(tmp)
            except OSError:
                pass
    _drop_obsolete(app_dir, set(files), managed)
    for base, dirs, _names in os.walk(app_dir):
        rel = os.path.relpath(base, app_dir).replace("\\", "/")
        if rel.split("/")[0] in ("data", "bin", "python", ".git"):
            dirs[:] = []
            continue
        if os.path.basename(base) == "__pycache__":
            shutil.rmtree(base, ignore_errors=True)
            dirs[:] = []
    return len(files)


def _drop_obsolete(app_dir: str, keep: set, managed) -> None:
    """Файлы прежней версии в pult и ui, которых в новой нет (и забытые временные .upd-)."""
    for top, must in dict(managed).items():
        if not all(m in keep for m in must):
            continue  # неполная папка в архиве — ничего не удаляем
        root = os.path.join(app_dir, top)
        for base, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in names:
                path = os.path.join(base, name)
                rel = os.path.relpath(path, app_dir).replace("\\", "/")
                if rel not in keep:
                    try:
                        os.remove(path)
                    except OSError:
                        pass


def read_tree(root: str) -> list:
    """Папка с распакованной версией → [(путь, содержимое)]."""
    out = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in names:
            path = os.path.join(base, name)
            with open(path, "rb") as f:
                out.append((os.path.relpath(path, root).replace("\\", "/"), f.read()))
    return out


def apply(app_dir: str) -> str:
    """data/update/files → папка программы. Возвращает новую версию или ''. Данные и ядро не трогаются.
    Не получилось — остаётся прежняя версия (скачанное обновление удаляется: программа скачает его снова)."""
    root = os.path.join(app_dir, "data", "update")
    ready = os.path.join(root, "ready.json")
    files = os.path.join(root, "files")
    if not os.path.isfile(ready) or not os.path.isdir(files):
        return ""
    try:
        with open(ready, encoding="utf-8") as f:
            version = json.load(f).get("version", "")
        try:
            replace_files(app_dir, read_tree(files))
        except (InstallError, OSError) as exc:
            try:
                with open(os.path.join(app_dir, "data", "update-failed.txt"), "w", encoding="utf-8") as f:
                    f.write(f"{version}: {exc}\n")
            except OSError:
                pass
            return ""
        return version
    finally:
        shutil.rmtree(root, ignore_errors=True)
