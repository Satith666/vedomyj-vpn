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
import re
import shutil
import time

KEEP = ("data", "bin", "python", ".git", "__pycache__")   # это из архива не берём и в программе не трогаем
# папки целиком из архива: лишние файлы в них удаляются — только если в архиве эта папка полная (есть главные файлы)
MANAGED = {"pult": ("pult/__init__.py", "pult/engine.py"), "ui": ("ui/index.html", "ui/app.js")}


# 1.35.1 — порядок в папке программы после обновления (только то, что точно наше и больше не нужно):
CACHES = (".ruff_cache", "__pycache__")          # служебные кэши — удаляются
OLD_TOP = ("extras",)                            # «Монстр» (блок рекламы, убран в 1.31) — в data/backups
DEV_TOP = (".github", ".gitignore")              # файлы разработки — убираются, если папка не git-репозиторий
_ARCHIVE = re.compile(r"^(?:VedomyjVPN-|Enigma-)+(\d+\.\d+(?:\.\d+)?)(?!\d|\.\d)[^/\\]*\.zip$", re.I)
REPORTS_DIR = "Отчёты"
OLD_KEEP = 2   # столько папок data/backups/old-files-… хранится

LAST: dict = {}   # что сделала последняя установка: {"version", "from", "files", "removed", "tidy", "report"}


class InstallError(RuntimeError):
    pass


def _version(text: str) -> str:
    m = re.search(r"^APP_VERSION\s*=\s*[\"']([^\"']+)[\"']", text, re.M)
    return m.group(1) if m else ""


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def _ungarble(name: str) -> str:
    """«╨Ю╨▒╨╜╨╛╨▓╨╕╤В╤М.bat» — имя из архива, распакованного без UTF-8 → «Обновить.bat». Не вышло — ''."""
    for cp in ("cp866", "cp437", "cp1251"):
        try:
            fixed = name.encode(cp).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue
        if fixed != name:
            return fixed
    return ""


def tidy(app_dir: str, keep_top: set, new_version: str) -> list:
    """Убрать из папки программы то, что осталось от старых версий. Чужое и своё (подписки, отчёты, сборки)
    не трогается. → список «что сделано» строками."""
    done = []
    git = os.path.isdir(os.path.join(app_dir, ".git"))
    old_dir = os.path.join(app_dir, "data", "backups", time.strftime("old-files-%Y%m%d-%H%M%S"))
    try:
        names = os.listdir(app_dir)
    except OSError:
        return done
    for name in names:
        path = os.path.join(app_dir, name)
        try:
            if name in CACHES and os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
                done.append(f"удалён кэш {name}")
            elif (name in OLD_TOP or (name in DEV_TOP and not git)) and name not in keep_top:
                os.makedirs(old_dir, exist_ok=True)
                shutil.move(path, os.path.join(old_dir, name))
                done.append(f"убрано {name} (копия — в data\\backups)")
            elif os.path.isfile(path) and name not in keep_top and _ungarble(name) in keep_top:
                os.remove(path)
                done.append(f"удалён дубль с испорченным именем ({_ungarble(name)})")
            elif os.path.isfile(path) and "-lists-" not in name and "android" not in name.lower():
                m = _ARCHIVE.match(name)
                if m and new_version and _vtuple(m.group(1)) < _vtuple(new_version):  # только что поставленный остаётся
                    os.remove(path)
                    done.append(f"удалён старый архив {name}")
        except OSError as exc:
            done.append(f"не удалось убрать {name}: {exc.strerror or exc}")
    root = os.path.join(app_dir, "data", "backups")
    try:
        olds = sorted(d for d in os.listdir(root) if d.startswith("old-files-"))
        for d in olds[:-OLD_KEEP]:
            shutil.rmtree(os.path.join(root, d), ignore_errors=True)
    except OSError:
        pass
    return done


def write_report(app_dir: str, info: dict) -> str:
    """Отчёт об обновлении в папке «Отчёты» — видно, что встало и что убрано."""
    lines = [f"Обновление Enigma {time.strftime('%Y-%m-%d %H:%M')}",
             f"Было: {info.get('from') or '?'}  →  стало: {info.get('version') or '?'}",
             f"Проверено после установки: в папке программы версия {info.get('installed') or '?'}"
             + (" — всё правильно." if info.get("installed") == info.get("version") else " — НЕ совпадает!"),
             f"Заменено файлов программы: {info.get('files', 0)}", ""]
    if info.get("removed"):
        lines += ["Удалены файлы прежней версии, которых нет в новой:"] + [f"  {x}" for x in info["removed"]] + [""]
    if info.get("tidy"):
        lines += ["Порядок в папке:"] + [f"  {x}" for x in info["tidy"]] + [""]
    lines += ["Подписки, настройки (data), ядро (bin) и встроенный Python не трогались."]
    folder = os.path.join(app_dir, REPORTS_DIR)
    try:
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, time.strftime("update-%Y%m%d-%H%M%S.txt"))
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return path
    except OSError:
        return ""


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
    try:
        with open(os.path.join(app_dir, "pult", "__init__.py"), encoding="utf-8") as f:
            old_version = _version(f.read())
    except OSError:
        old_version = ""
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
    removed = _drop_obsolete(app_dir, set(files), managed)
    for base, dirs, _names in os.walk(app_dir):
        rel = os.path.relpath(base, app_dir).replace("\\", "/")
        if rel.split("/")[0] in ("data", "bin", "python", ".git"):
            dirs[:] = []
            continue
        if os.path.basename(base) == "__pycache__":
            shutil.rmtree(base, ignore_errors=True)
            dirs[:] = []
    new_version = _version(files["pult/__init__.py"][1].decode("utf-8", "replace")) if "pult/__init__.py" in files else ""
    LAST.clear()
    LAST.update(version=new_version, files=len(files), removed=removed, **{"from": old_version})
    if new_version:
        LAST["tidy"] = tidy(app_dir, {rel.split("/")[0] for rel in files}, new_version)
        try:
            with open(os.path.join(app_dir, "pult", "__init__.py"), encoding="utf-8") as f:
                LAST["installed"] = _version(f.read())
        except OSError:
            LAST["installed"] = ""
        LAST["report"] = write_report(app_dir, LAST)
    return len(files)


def _drop_obsolete(app_dir: str, keep: set, managed) -> list:
    """Файлы прежней версии в pult и ui, которых в новой нет (и забытые временные .upd-). → что удалено."""
    gone = []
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
                        if not name.startswith(".upd-"):
                            gone.append(rel)
                    except OSError:
                        pass
    return gone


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
