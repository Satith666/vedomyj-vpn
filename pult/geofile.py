"""1.34: списки заблокированных сайтов файлом — для тех, у кого GitHub не открывается и списки не обновляются сами.

Владелец выкладывает в Telegram-канал файл «Enigma-lists-ГГГГ-ММ-ДД.zip» (его раз в неделю собирает GitHub,
build/release_files.py lists). Внутри:
  lists.json — {"payload": "<JSON-строка>", "sig": "<base64>"} (подпись — тот же ключ выпусков, что у обновлений),
               payload: {"kind": "lists", "date": "ГГГГ-ММ-ДД", "source": "...", "files": {имя: {"sha256", "size"}}}
  geosite.dat, geoip.dat — сами списки (runetfreedom/russia-v2ray-rules-dat).
Программа находит файл в «Загрузках» (как файл обновления), проверяет подпись и контрольные суммы и ставит оба
списка разом. Если в сборке есть открытый ключ — ставится только подписанный файл.
"""

from __future__ import annotations

import calendar
import hashlib
import json
import os
import re
import secrets
import time
import zipfile

from . import update, xray

PREFIX = "Enigma-lists-"
NAME_RX = re.compile(r"Enigma-lists-(\d{4}-\d{2}-\d{2})(?: \(\d+\))?\.zip")
MAX_FILE = 200 * 1024 * 1024
FILES = tuple(xray.GEO_FILES)  # geosite.dat, geoip.dat
MIN_SIZE = 10_000


class ListsError(Exception):
    pass


def file_name(date: str) -> str:
    return f"{PREFIX}{date}.zip"


def _date_ok(date: str) -> bool:
    try:
        time.strptime(date, "%Y-%m-%d")
        return True
    except (TypeError, ValueError):
        return False


def date_ts(date: str) -> float:
    """Полдень этого дня по UTC — «возраст» списков в программе считается от него."""
    return calendar.timegm(time.strptime(date, "%Y-%m-%d")) + 12 * 3600


def make_package(src_dir: str, out_path: str, date: str, source: str, key: dict | None = None) -> dict:
    """Собрать файл списков из папки с geosite.dat и geoip.dat (на GitHub: build/release_files.py lists)."""
    if not _date_ok(date):
        raise ListsError(f"дата должна быть ГГГГ-ММ-ДД, а не «{date}»")
    files = {}
    for name in FILES:
        with open(os.path.join(src_dir, name), "rb") as f:
            data = f.read()
        if len(data) < MIN_SIZE:
            raise ListsError(f"{name}: файл слишком маленький, похоже, скачалось не то")
        files[name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    manifest = {"kind": "lists", "date": date, "source": source[:200], "files": files}
    signed = update.pack(manifest, int(key["n"]), int(key["d"])) if key and key.get("d") else \
        {"payload": json.dumps(manifest, ensure_ascii=False, sort_keys=True), "sig": ""}
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("lists.json", json.dumps(signed, ensure_ascii=False))
        for name in FILES:
            z.write(os.path.join(src_dir, name), name)
    return manifest


def is_lists_file(path: str) -> bool:
    """Это файл списков (а не обновление программы)? Смотрим внутрь, а не на имя: файл могли переименовать."""
    try:
        with zipfile.ZipFile(path) as z:
            return "lists.json" in z.namelist()
    except (OSError, zipfile.BadZipFile):
        return False


def inspect(path: str, key: dict | None = None) -> dict:
    """{"date", "source", "signed", "trusted"}. Испорчен, чужой формат или не сходятся суммы — ListsError."""
    key = key if key is not None else update.PUBLIC_KEY
    bad = "это не файл списков Enigma (или он повреждён)"
    try:
        if os.path.getsize(path) > MAX_FILE:
            raise ListsError("файл слишком большой для списков сайтов")
        with zipfile.ZipFile(path) as z:
            info = {i.filename: i for i in z.infolist()}
            if "lists.json" not in info or info["lists.json"].file_size > 64 * 1024:
                raise ListsError(bad)
            signed = json.loads(z.read("lists.json").decode("utf-8"))
            if not isinstance(signed, dict) or not isinstance(signed.get("payload"), str):
                raise ListsError(bad)
            manifest = json.loads(signed["payload"])
            if not isinstance(manifest, dict) or manifest.get("kind") != "lists" or not _date_ok(manifest.get("date")):
                raise ListsError(bad)
            want = manifest.get("files") or {}
            for name in FILES:
                meta = want.get(name) or {}
                zi = info.get(name)
                # размер в архиве сверяем до распаковки: «бомба» из маленького zip не распакуется
                if zi is None or zi.file_size != meta.get("size") or not MIN_SIZE <= zi.file_size <= MAX_FILE:
                    raise ListsError("файл списков повреждён (не тот размер)")
                h = hashlib.sha256()
                with z.open(name) as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                if h.hexdigest() != meta.get("sha256"):
                    raise ListsError("файл списков повреждён (не совпала контрольная сумма)")
    except ListsError:
        raise
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        raise ListsError(bad) from exc
    trusted = bool(key.get("n")) and update.unpack(signed, key) is not None
    return {"date": manifest["date"], "source": str(manifest.get("source", ""))[:200],
            "signed": bool(signed.get("sig")), "trusted": trusted}


def install(path: str, paths: xray.Paths, key: dict | None = None) -> dict:
    """Проверить и поставить оба списка разом (сначала рядом под временными именами, потом замена).
    Файлы держит работающее ядро — PermissionError (программа тогда ставит с переподключением)."""
    key = key if key is not None else update.PUBLIC_KEY
    info = inspect(path, key)
    if key.get("n") and not info["trusted"]:
        raise ListsError("файл не подписан автором программы — не ставлю (возможно, подделка)")
    os.makedirs(paths.bin_dir, exist_ok=True)
    suffix = f".{secrets.token_hex(4)}.tmp"
    tmp = []
    try:
        with zipfile.ZipFile(path) as z:
            for name in FILES:
                dest = os.path.join(paths.bin_dir, name) + suffix
                with z.open(name) as src, open(dest, "wb") as out:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        out.write(chunk)
                tmp.append(name)
        for name in FILES:
            dest = os.path.join(paths.bin_dir, name)
            os.replace(dest + suffix, dest)
    finally:
        for name in tmp:
            try:
                os.remove(os.path.join(paths.bin_dir, name) + suffix)
            except OSError:
                pass
    mark = os.path.join(paths.bin_dir, xray.GEO_MARK)
    with open(mark, "w", encoding="utf-8") as f:
        f.write(f"file {file_name(info['date'])} ({info['source'] or 'runetfreedom'})\n{info['date']} 12:00\n")
    ts = date_ts(info["date"])
    os.utime(mark, (ts, ts))  # «возраст» списков — от даты сборки файла, а не от установки
    return info


def current_ts(paths: xray.Paths) -> float:
    """Когда собраны списки, которые стоят сейчас (0 — списков нет)."""
    try:
        return os.path.getmtime(os.path.join(paths.bin_dir, xray.GEO_MARK)) if paths.geo_ready() else 0.0
    except OSError:
        return 0.0


def find_files(paths: xray.Paths, dirs: list[str] | None = None) -> list[dict]:
    """Файлы списков новее тех, что стоят (больше чем на сутки), самые новые — первыми: [{"path", "date"}]."""
    have = current_ts(paths)
    out = []
    for d in dirs if dirs is not None else update.download_dirs():
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            m = NAME_RX.fullmatch(name)
            if m and _date_ok(m.group(1)) and date_ts(m.group(1)) > have + 86400:
                out.append({"path": os.path.join(d, name), "date": m.group(1)})
    out.sort(key=lambda x: x["date"], reverse=True)
    return out
