"""Обновление самой программы: файл выпуска latest.json на GitHub, подписанный ключом владельца.

latest.json: {"payload": "<JSON-строка>", "sig": "<base64>"}. В payload: {"version", "notes", "pc": {"url", "sha256"},
"android": {"url", "sha256", "version_code"}}. Подпись — RSA PKCS#1 v1.5 + SHA-256 над байтами payload (UTF-8):
программа для ПК и телефона проверяют одни и те же байты, без пересборки JSON.
Открытый ключ вшит сюда (PUBLIC_KEY); закрытый хранится только у владельца (секрет GitHub Actions).
Пока ключа и адреса нет (UPDATE_URL пустой), автообновление выключено — программа так и пишет.

Скачанное обновление проверяется по SHA-256 из подписанного файла, распаковывается в data/update/ и
ставится при следующем запуске (main.py → apply_staged) — до загрузки остального кода программы.
Папки data/, bin/ и python/ обновление не трогает.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import zipfile

from . import APP_VERSION, netutil

# адрес latest.json; вписывает сборка (build/release_files.py key): ветка updates репозитория на GitHub
UPDATE_URL = ""
# 1.38.2: зеркала того же подписанного файла (jsDelivr — другой домен: работает, когда GitHub недоступен).
# Подпись одна, поэтому подменённое зеркало ничего не испортит; берётся самая новая версия с верной подписью.
UPDATE_URLS: list = []
# открытый ключ подписи выпусков: {"n": <модуль>, "e": 65537} (создаётся build/release_keys.py)
PUBLIC_KEY: dict = {}

KEEP = ("data", "bin", "python", ".git")
ALLOW_HTTP = False  # только для самопроверки (локальный сервер без https)
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


class UpdateError(Exception):
    pass


def sources() -> list[str]:
    """Все адреса файла выпуска по порядку, без повторов."""
    out: list[str] = []
    for u in [UPDATE_URL] + list(UPDATE_URLS or []):
        if isinstance(u, str) and u and u not in out:
            out.append(u)
    return out


def configured() -> bool:
    return bool(sources() and PUBLIC_KEY.get("n"))


def critical(manifest: dict) -> bool:
    """Выпуск просит обновиться обязательно: эта версия ниже min_version (например, в ней нашли уязвимость)."""
    mv = str(manifest.get("min_version", "") or "")
    return bool(mv) and newer(mv, APP_VERSION)


def pack(manifest: dict, n: int, d: int) -> dict:
    """Подписать выпуск (build/sign_release.py)."""
    import base64
    payload = json.dumps(manifest, ensure_ascii=False, sort_keys=True)
    return {"payload": payload, "sig": base64.b64encode(rsa_sign(payload.encode("utf-8"), n, d)).decode()}


def rsa_verify(message: bytes, sig: bytes, n: int, e: int) -> bool:
    """RSA PKCS#1 v1.5 с SHA-256: сравниваем блок целиком — без разбора, поэтому без известных обходов."""
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    m = pow(int.from_bytes(sig, "big"), e, n)
    em = m.to_bytes(k, "big")
    t = _SHA256_PREFIX + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return em == expected


def rsa_sign(message: bytes, n: int, d: int) -> bytes:
    k = (n.bit_length() + 7) // 8
    t = _SHA256_PREFIX + hashlib.sha256(message).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def unpack(signed: dict, key: dict | None = None) -> dict | None:
    """Проверить подпись и вернуть выпуск (или None, если подпись не сходится)."""
    import base64
    key = key or PUBLIC_KEY
    try:
        payload = signed["payload"]
        sig = base64.b64decode(signed.get("sig", ""))
        if not rsa_verify(payload.encode("utf-8"), sig, int(key["n"]), int(key.get("e", 65537))):
            return None
        manifest = json.loads(payload)
        return manifest if isinstance(manifest, dict) else None
    except Exception:
        return None


def newer(a: str, b: str) -> bool:
    """Версия a новее b ("1.10.0" > "1.9.3")."""
    def parts(v):
        return tuple(int(x) for x in (v or "0").split(".") if x.isdigit())
    return parts(a) > parts(b)


def _fetch_one(url: str, proxy_port: int | None, key: dict | None) -> dict:
    status, _, body = netutil.http_get(url, proxy_port=proxy_port, timeout=20, max_bytes=256 * 1024, doh=True)
    if status != 200:
        raise UpdateError(f"файл выпуска не скачался (код {status})")
    try:
        signed = json.loads(body.decode("utf-8"))
    except ValueError as exc:
        raise UpdateError("файл выпуска испорчен") from exc
    manifest = unpack(signed, key) if isinstance(signed, dict) else None
    if manifest is None:
        raise UpdateError("подпись выпуска не сходится — обновление не будет установлено")
    return manifest


def fetch_manifest(proxy_port: int | None = None, url: str | None = None, key: dict | None = None) -> dict:
    """Файл выпуска: с одного адреса (url) или со всех зеркал — самая новая версия с верной подписью.
    Зеркало может отставать (кэш jsDelivr) или быть подменено — такое просто не выбирается."""
    if url:
        return _fetch_one(url, proxy_port, key)
    best: dict | None = None
    errors: list[Exception] = []
    for u in sources():
        try:
            m = _fetch_one(u, proxy_port, key)
        except Exception as exc:  # noqa: BLE001 — одно зеркало не отвечает, пробуем остальные
            errors.append(exc)
            continue
        if best is None or newer(str(m.get("version", "")), str(best.get("version", ""))):
            best = m
    if best is not None:
        return best
    forged = [e for e in errors if "подпись" in str(e)]
    raise (forged or errors or [UpdateError("адрес файла выпуска не задан")])[0]


def stage(manifest: dict, data_dir: str, proxy_port: int | None = None) -> str:
    """Скачать архив для ПК, проверить SHA-256, распаковать в data/update/files. → путь к готовому обновлению."""
    pc = manifest.get("pc") or {}
    want = str(pc.get("sha256", "")).lower()
    urls = [u for u in (pc.get("urls") or [pc.get("url", "")]) if isinstance(u, str)
            and (u.startswith("https://") or (ALLOW_HTTP and u.startswith("http://")))]
    if not urls or len(want) != 64:
        raise UpdateError("в файле выпуска нет архива для компьютера")
    root = os.path.join(data_dir, "update")
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root, exist_ok=True)
    archive = os.path.join(root, "update.zip")
    err: Exception | None = None
    for url in urls:  # зеркала архива: первое, с которого скачалось ровно то, что подписано
        try:
            netutil.download_file(url, archive, proxy_port=proxy_port, timeout=300)
        except Exception as exc:  # noqa: BLE001
            err = err or exc
            continue
        h = hashlib.sha256()
        with open(archive, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() == want:
            err = None
            break
        err = UpdateError("архив обновления повреждён (не совпала контрольная сумма)")
    if err is not None:
        shutil.rmtree(root, ignore_errors=True)
        raise err if isinstance(err, UpdateError) else UpdateError(f"архив обновления не скачался: {err}")
    with zipfile.ZipFile(archive) as z:
        _extract(z, os.path.join(root, "files"))
    os.remove(archive)
    with open(os.path.join(root, "ready.json"), "w", encoding="utf-8") as f:
        json.dump({"version": manifest.get("version", ""), "from": APP_VERSION}, f)
    return root


def _extract(z: zipfile.ZipFile, files: str) -> int:
    """Распаковать файлы программы (без data, bin, python и чужих путей). → сколько файлов."""
    n = 0
    for info in z.infolist():
        name = info.filename.replace("\\", "/")
        parts = [p for p in name.split("/") if p]
        if parts and parts[0] == "VedomyjVPN":
            parts = parts[1:]
        if not parts or ".." in parts or name.startswith("/") or ":" in parts[0] or parts[0] in KEEP:
            continue  # чужие пути и папки с данными не трогаем
        dest = os.path.join(files, *parts)
        if info.is_dir():
            os.makedirs(dest, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with z.open(info) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out)
        n += 1
    return n


# ---------- 1.33: обновление из файла (выкладывается в Telegram) ----------
# Файл VedomyjVPN-<версия>-update.zip: внутри update.json (подписанный выпуск: версия, что нового, SHA-256)
# и app.zip (файлы программы без python, bin и data). Человек скачивает его из канала, программа находит его
# в «Загрузках» и ставит. Если в сборке есть открытый ключ (её собрал GitHub с ключом владельца) — ставится
# только файл, подписанный этим ключом: подделку из чужого канала программа не поставит.

FILE_PREFIX, FILE_SUFFIX = "Enigma-", "-update.zip"  # 1.34: было «VedomyjVPN-» — такие файлы тоже находятся
MAX_FILE = 80 * 1024 * 1024


def key_configured() -> bool:
    return bool(PUBLIC_KEY.get("n"))


def make_package(app_dir: str, out_path: str, version: str, notes: str, key: dict | None = None,
                 skip: tuple = ()) -> dict:
    """Собрать файл обновления из папки программы (сборка на GitHub: build/make_update.py)."""
    import io
    buf = io.BytesIO()
    skipped = set(KEEP) | set(skip) | {"__pycache__"}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for base, dirs, names in os.walk(app_dir):
            dirs[:] = sorted(d for d in dirs if d not in skipped)  # data, bin, python, .git — не трогаем
            for name in sorted(names):
                path = os.path.join(base, name)
                rel = os.path.relpath(path, app_dir).replace(os.sep, "/")
                if rel in skipped or name.endswith(".pyc"):
                    continue
                z.write(path, rel)
    app = buf.getvalue()
    manifest = {"kind": "pc-update", "version": version, "notes": notes[:3000],
                "sha256": hashlib.sha256(app).hexdigest(), "size": len(app)}
    signed = pack(manifest, int(key["n"]), int(key["d"])) if key and key.get("d") else \
        {"payload": json.dumps(manifest, ensure_ascii=False, sort_keys=True), "sig": ""}
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_STORED) as z:
        z.writestr("update.json", json.dumps(signed, ensure_ascii=False))
        z.writestr("app.zip", app)
    return manifest


def inspect_file(path: str, key: dict | None = None) -> dict:
    """Что в файле обновления: {"version", "notes", "signed", "trusted"}. Испорчен или чужой формат — UpdateError."""
    key = key if key is not None else PUBLIC_KEY
    try:
        if os.path.getsize(path) > MAX_FILE:
            raise UpdateError("файл слишком большой для обновления программы")
        with zipfile.ZipFile(path) as z:
            signed = json.loads(z.read("update.json").decode("utf-8"))
            app = z.read("app.zip")
    except UpdateError:
        raise
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        raise UpdateError("это не файл обновления Enigma (или он повреждён)") from exc
    if not isinstance(signed, dict) or not isinstance(signed.get("payload"), str):
        raise UpdateError("это не файл обновления Enigma (или он повреждён)")
    trusted = bool(key.get("n")) and unpack(signed, key) is not None
    try:
        manifest = json.loads(signed["payload"])
    except ValueError as exc:
        raise UpdateError("файл обновления повреждён") from exc
    if manifest.get("kind") != "pc-update" or hashlib.sha256(app).hexdigest() != manifest.get("sha256"):
        raise UpdateError("файл обновления повреждён (не совпала контрольная сумма)")
    return {"version": str(manifest.get("version", "")), "notes": str(manifest.get("notes", ""))[:3000],
            "signed": bool(signed.get("sig")), "trusted": trusted}


def stage_file(path: str, data_dir: str, key: dict | None = None) -> dict:
    """Проверить и подготовить обновление из файла: поставится при перезапуске (как скачанное)."""
    key = key if key is not None else PUBLIC_KEY
    info = inspect_file(path, key)
    if key.get("n") and not info["trusted"]:
        raise UpdateError("файл не подписан автором программы — не ставлю (возможно, подделка)")
    if not newer(info["version"], APP_VERSION):
        raise UpdateError(f"в файле версия {info['version'] or '?'}, а у тебя уже {APP_VERSION}")
    root = os.path.join(data_dir, "update")
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root, exist_ok=True)
    import io
    with zipfile.ZipFile(path) as outer, zipfile.ZipFile(io.BytesIO(outer.read("app.zip"))) as z:
        if not _extract(z, os.path.join(root, "files")):
            shutil.rmtree(root, ignore_errors=True)
            raise UpdateError("в файле обновления нет файлов программы")
    with open(os.path.join(root, "ready.json"), "w", encoding="utf-8") as f:
        json.dump({"version": info["version"], "from": APP_VERSION}, f)
    return info


KNOWN_FOLDERS = {  # FOLDERID_* Windows: настоящие «Загрузки», рабочий стол и документы (могут быть на D: или в OneDrive)
    "downloads": "{374DE290-123F-4565-9164-39C4925E467B}",
    "desktop": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
    "documents": "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
}


def known_folder(name: str) -> str:
    """Путь папки Windows по её FOLDERID (SHGetKnownFolderPath). Не Windows или не вышло — ""."""
    if os.name != "nt":
        return ""
    try:
        import ctypes
        import uuid
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                        ("Data4", ctypes.c_ubyte * 8)]
        u = uuid.UUID(KNOWN_FOLDERS[name])
        g = GUID(u.time_low, u.time_mid, u.time_hi_version, (ctypes.c_ubyte * 8)(*u.bytes[8:]))
        out = ctypes.c_wchar_p()
        shell32, ole32 = ctypes.windll.shell32, ctypes.windll.ole32
        if shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(out)) != 0:
            return ""
        try:
            return out.value or ""
        finally:
            ole32.CoTaskMemFree(out)
    except Exception:
        return ""


def download_dirs() -> list[str]:
    """Где обычно оказывается файл из Telegram. 1.35: настоящая папка «Загрузки» Windows (её переносят на другой диск
    или в OneDrive), рабочий стол оттуда же, папки Telegram Desktop в «Загрузках» и «Документах»; плюс обычные пути."""
    home = os.path.expanduser("~")
    downloads = [known_folder("downloads"), os.path.join(home, "Downloads"), os.path.join(home, "Загрузки")]
    desktops = [known_folder("desktop"), os.path.join(home, "Desktop"), os.path.join(home, "OneDrive", "Desktop")]
    docs = [known_folder("documents"), os.path.join(home, "Documents")]
    cands = [d for d in downloads if d] + [os.path.join(d, "Telegram Desktop") for d in downloads + docs if d] + \
        [d for d in desktops if d]
    out, seen = [], set()
    for d in cands:
        key = os.path.normcase(os.path.abspath(d))
        if key in seen or not os.path.isdir(d):
            continue
        seen.add(key)
        out.append(d)
    return out


def find_files(dirs: list[str] | None = None) -> list[dict]:
    """Файлы обновления новее этой версии, самые новые — первыми: [{"path", "version"}]."""
    import re
    out = []
    for d in dirs if dirs is not None else download_dirs():
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            # «Enigma-1.34.0-update.zip» (до 1.34 — «VedomyjVPN-…»), Telegram при повторе добавляет « (1)»
            m = re.fullmatch(r"(?:Enigma|VedomyjVPN)-(\d+(?:\.\d+){1,3})-update(?: \(\d+\))?\.zip", name)
            if m and newer(m.group(1), APP_VERSION):
                out.append({"path": os.path.join(d, name), "version": m.group(1)})
    out.sort(key=lambda x: tuple(int(p) for p in x["version"].split(".")), reverse=True)
    return out


def apply_staged(app_dir: str) -> str:
    """Поставить готовое обновление (см. apply_update.py — его main.py вызывает до загрузки программы)."""
    from .apply_update import apply
    return apply(app_dir)
