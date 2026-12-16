"""Обход замедлений без VPN: zapret (winws.exe из сборки Flowseal/zapret-discord-youtube) и ByeDPI (ciadpi.exe).

Как это работает:
- zapret перехватывает пакеты на уровне Windows (драйвер WinDivert), поэтому ему нужны права администратора.
  Его запускает помощник admin_helper.py, которому Windows один раз за сеанс даёт эти права.
- ByeDPI — обычная программа-прокси (SOCKS5 на 127.0.0.1), прав администратора не требует.
- Стратегия — набор параметров запуска. Программа перебирает стратегии и проверяет YouTube и Discord.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

from . import netutil

IS_WINDOWS = sys.platform == "win32"
ZAPRET_REPO = "Flowseal/zapret-discord-youtube"
BYEDPI_REPO = "hufrea/byedpi"

YOUTUBE_DOMAINS = ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com",
                   "youtubei.googleapis.com", "yt.be"]
DISCORD_DOMAINS = ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com",
                   "discord.dev", "discord.new", "discord.gift", "discordstatus.com", "dis.gd"]
# 1.40: Steam — магазин, сообщество, картинки, чат друзей (выключатель dpi_steam, по умолчанию выключен).
# Загрузка игр (steamcontent.com) сюда не входит: она и так идёт напрямую.
STEAM_DOMAINS = ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamusercontent.com", "steam-chat.com",
                 "steamgames.com", "steamcdn-a.akamaihd.net"]

# Что проверяем: (хост, путь, сколько байт скачать). Замедление видно по тому, что большая страница
# не докачивается или качается очень медленно; блокировка — по обрыву соединения.
CHECKS = {
    "youtube": [("www.youtube.com", "/", 600_000), ("redirector.googlevideo.com", "/report_mapping", 2_000)],
    "discord": [("discord.com", "/api/v9/experiments", 2_000), ("gateway.discord.gg", "/", 500)],
}

# Наборы параметров ByeDPI: (понятное название, параметры)
BYEDPI_STRATEGIES = [
    ("Перестановка частей", "--disorder 1"),
    ("Разделение и запись TLS", "--split 1+s --tlsrec 1+s"),
    ("Перестановка и запись TLS", "--disorder 1 --tlsrec 1+s"),
    ("Поддельный пакет", "--fake -1 --ttl 8"),
    ("Поддельный пакет и запись TLS", "--fake -1 --ttl 8 --tlsrec 1+s"),
    ("Разделение и перестановка", "--split 1+s --disorder 3+s"),
    ("Перестановка с поддельным пакетом", "--disorder 1 --fake -1"),
    ("Внеполосные данные", "--oob 1"),
    ("Внеполосные данные и запись TLS", "--oob 1 --tlsrec 1+s"),
    ("Авто: при сбросе соединения", "--disorder 1 --auto=torst --tlsrec 1+s"),
    ("Поддельный пакет, короткий TTL", "--fake -1 --ttl 5"),
    ("Разделение SNI", "--split 1+h --disorder 1+h"),
    ("Поддельный пакет и разделение", "--fake -1 --ttl 6 --split 1+s --tlsrec 1+s"),
    ("Авто с поддельным пакетом", "--disorder 1 --auto=torst,redirect,ssl_err --fake -1 --ttl 8 --tlsrec 1+s"),
]


class DpiError(RuntimeError):
    pass


class DpiAdminError(DpiError):
    """Windows не дала прав администратора — без них zapret не работает."""


# ---------- пути ----------

class DpiPaths:
    def __init__(self, bin_dir: str, data_dir: str):
        self.zapret_dir = os.path.join(bin_dir, "zapret")
        self.byedpi_dir = os.path.join(bin_dir, "byedpi")
        self.data_dir = data_dir

    @property
    def winws1(self) -> str:
        return os.path.join(self.zapret_dir, "bin", "winws.exe")

    @property
    def winws2(self) -> str:
        """Flowseal 2.0 (декабрь 2026) перешёл на zapret2: bin/winws2.exe + скрипты lua."""
        return os.path.join(self.zapret_dir, "bin", "winws2.exe")

    @property
    def winws(self) -> str:
        """Программа zapret этой сборки: winws2.exe (2.0+), иначе winws.exe."""
        return self.winws2 if os.path.isfile(self.winws2) else self.winws1

    @property
    def winws_kind(self) -> str:
        return "winws2" if os.path.isfile(self.winws2) else "winws"

    @property
    def ciadpi(self) -> str:
        return os.path.join(self.byedpi_dir, "ciadpi.exe" if IS_WINDOWS else "ciadpi")

    def zapret_installed(self) -> bool:
        return os.path.isfile(self.winws1) or os.path.isfile(self.winws2)

    def byedpi_installed(self) -> bool:
        return os.path.isfile(self.ciadpi)

    def version(self, which: str) -> str:
        path = os.path.join(self.zapret_dir if which == "zapret" else self.byedpi_dir, "version.txt")
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""


# ---------- стратегии zapret из .bat-файлов ----------

def _expand(text: str, root: str) -> str:
    bin_dir = os.path.join(root, "bin") + os.sep
    lists = os.path.join(root, "lists") + os.sep
    lua = os.path.join(root, "lua") + os.sep
    # игровой фильтр и «YouTube по WebSocket» в сборке включаются отдельно (service.bat) — по умолчанию выключены
    values = {"BIN": bin_dir, "LISTS": lists, "LUA": lua, "GAMEFILTER": "12", "GAMEFILTERTCP": "12", "GAMEFILTERUDP": "12"}
    text = text.replace("%~dp0", root + os.sep)
    return re.sub(r"%(\w+)%", lambda m: values.get(m.group(1).upper(), ""), text)


def _split_args(text: str) -> list[str]:
    """Разбор как в cmd.exe: пробелы разделяют, кавычки группируют и убираются."""
    args, cur, quoted, has = [], [], False, False
    for ch in text:
        if ch == '"':
            quoted = not quoted
            has = True
        elif ch.isspace() and not quoted:
            if cur or has:
                args.append("".join(cur))
            cur, has = [], False
        else:
            cur.append(ch)
    if cur or has:
        args.append("".join(cur))
    return [a for a in args if a not in ("^", "^^")]


_RX_WINWS = re.compile(r"winws2?\.exe", re.I)


def parse_strategy(bat_text: str, root: str) -> list[str] | None:
    """Достаёт параметры winws.exe / winws2.exe из .bat-файла стратегии. None — если запуска там нет.
    В сборках 2.0 строки продолжаются «^» и пустыми строками между блоками — они тоже часть команды."""
    lines = bat_text.replace("\r\n", "\n").split("\n")
    for i, line in enumerate(lines):
        m = _RX_WINWS.search(line)
        if not m or line.lstrip().startswith("::") or line.lstrip().lower().startswith("rem "):
            continue
        parts = [line]
        j = i
        while parts[-1].rstrip().endswith("^") and j + 1 < len(lines):
            parts[-1] = parts[-1].rstrip()[:-1]
            j += 1
            while j + 1 < len(lines) and not lines[j].strip():  # пустая строка после «^» — продолжение
                j += 1
            parts.append(lines[j])
        cmd = " ".join(p.strip() for p in parts)
        m = _RX_WINWS.search(cmd)
        rest = cmd[m.end():]
        if rest.startswith('"'):
            rest = rest[1:]
        return _split_args(_expand(rest, root))
    return None


def list_strategies(root: str) -> list[dict]:
    """[{name, args}] из всех .bat-файлов сборки (кроме service.bat)."""
    out = []
    try:
        names = sorted(os.listdir(root), key=lambda n: (n.lower() != "general.bat", n.lower()))
    except OSError:
        return []
    for name in names:
        if not name.lower().endswith(".bat") or name.lower().startswith("service"):
            continue
        try:
            with open(os.path.join(root, name), encoding="utf-8", errors="replace") as f:
                args = parse_strategy(f.read(), root)
        except OSError:
            continue
        if args:
            out.append({"name": name[:-4], "args": args})
    return out


def ensure_list_files(args: list[str]) -> None:
    """Сборка может ссылаться на пользовательские списки, которых ещё нет, — winws тогда не запустится."""
    for a in args:
        if "=" not in a:
            continue
        key, value = a.split("=", 1)
        if key in ("--hostlist", "--hostlist-exclude", "--ipset", "--ipset-exclude") and value and not os.path.exists(value):
            try:
                os.makedirs(os.path.dirname(value), exist_ok=True)
                open(value, "a", encoding="utf-8").close()
            except OSError:
                pass


EXCLUDE_BEGIN = "# VEDOMYJ VPN: vpn servers, zapret must not touch them (written by the app)"  # метки в файле zapret
EXCLUDE_END = "# VEDOMYJ VPN: end"


def exclude_file(args: list[str]) -> str:
    """Куда писать адреса, которые zapret не должен трогать: свой список сборки (…-user.txt), иначе общий."""
    files = []
    for a in args:
        key, _, value = a.partition("=")
        if key == "--ipset-exclude" and value:
            files.append(value.strip('"'))
    user = [f for f in files if "user" in os.path.basename(f).lower()]
    return (user or files or [""])[0]


def winws_error(text: str) -> str:
    """1.36.2: коротко, что ответил winws: без строки о версии («github version v1.0.7 (…) lua_compat_ver 6») и
    без длинного пути (папка пользователя — только имя файла)."""
    text = re.sub(r"^.*?lua_compat_ver\s+\d+\s*", "", (text or "").strip(), flags=re.S)
    text = re.sub(r"^github version \S+( \([0-9a-f]+\))?\s*", "", text)
    text = re.sub(r"'([A-Za-z]:\\[^']*\\)([^'\\]+)'", r"'\2'", text)
    text = " ".join(text.split())
    return text[:200] or "неизвестная ошибка"


def exclude_every_profile(args: list[str]) -> list[str]:
    """1.35.2: исключение в zapret действует только внутри своего профиля (профили разделяет --new, у каждого свой
    фильтр). В сборке бывают профили без --ipset-exclude — например «любой HTTP на 80» или «любой TLS на 443»; они
    продолжали «чинить» соединение с VPN-сервером (свой протокол похож на HTTP — ему доставалось сильнее всех).
    Дописываем тот же файл исключений, что уже есть в сборке, в каждый профиль с обработкой, где его нет."""
    path = exclude_file(args)
    if not path:
        return list(args)
    token = next(a for a in args if a.partition("=")[0] == "--ipset-exclude" and a.partition("=")[2].strip('"') == path)
    out: list[str] = []
    prof: list[str] = []

    def flush() -> None:
        acts = any(a.startswith(("--dpi-desync", "--lua-desync")) for a in prof)
        has = any(a.partition("=")[0] == "--ipset-exclude" and a.partition("=")[2].strip('"') == path for a in prof)
        out.extend(prof + ([token] if acts and not has else []))

    for a in args:
        if a == "--new":
            flush()
            out.append(a)
            prof = []
        else:
            prof.append(a)
    flush()
    return out


def exclude_ips_every_profile(args: list[str], ips) -> list[str]:
    """1.36.3, zapret2: адреса VPN-серверов — прямо в параметрах каждого профиля с обработкой
    (--ipset-exclude-ip=адрес,адрес — без файла). Файл исключений, дописанный во все профили, zapret2 не принимал
    («failed to register ipset»: в сборке Flowseal 2.0 профили собираются из шаблонов, и файл попадал в профиль
    дважды), а без исключения zapret2 «чинил» соединение с VPN-сервером — Google: «неподдерживаемый протокол».
    Шаблоны (--template) не трогаем: их профили получают исключение сами."""
    import ipaddress
    good = []
    for ip in sorted({str(x).strip() for x in ips or () if x}):
        try:
            good.append(str(ipaddress.ip_network(ip, strict=False)) if "/" in ip else str(ipaddress.ip_address(ip)))
        except ValueError:
            continue
    if not good:
        return list(args)
    token = "--ipset-exclude-ip=" + ",".join(good)
    out: list[str] = []
    prof: list[str] = []

    def flush() -> None:
        acts = any(a.startswith(("--dpi-desync", "--lua-desync")) for a in prof)
        template = any(a == "--template" or a.startswith("--template=") for a in prof)
        out.extend(prof + ([token] if acts and not template else []))

    for a in args:
        if a == "--new" or a.startswith("--new="):
            flush()
            out.append(a)
            prof = []
        else:
            prof.append(a)
    flush()
    return out


def set_exclude_ips(args: list[str], ips) -> bool:
    """1.32.1: адреса VPN-серверов — в список исключений zapret. В сборке есть профили «IP TLS» и «IP Quic»
    по огромному списку зарубежных адресов (ipset-all): без исключения zapret «чинит» и само соединение с
    VPN-сервером — VPN работает криво, сайты обрываются. Возвращает True, если список поменялся."""
    path = exclude_file(args)
    if not path:
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        lines = []
    keep, inside = [], False
    for ln in lines:
        if ln.strip() == EXCLUDE_BEGIN:
            inside = True
        elif ln.strip() == EXCLUDE_END:
            inside = False
        elif not inside:
            keep.append(ln)
    ours = sorted({ip.strip() for ip in ips if ip and ip.strip()})
    new = keep + ([EXCLUDE_BEGIN] + ours + [EXCLUDE_END] if ours else [])
    if new == lines:
        return False
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(new) + "\n")
    except OSError:
        return False
    return True


def add_custom_domains(root: str, domains: list[str]) -> None:
    """Свои сайты пользователя дописываются в общий список zapret (после обновления — снова)."""
    path = os.path.join(root, "lists", "list-general.txt")
    if not domains or not os.path.isfile(path):
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        have = {ln.strip().lower() for ln in f if ln.strip()}
    new = [d for d in domains if d.lower() not in have]
    if new:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n" + "\n".join(new) + "\n")


# ---------- скачивание с GitHub ----------

def latest_release(repo: str, proxy_port: int | None = None) -> dict:
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_TOKEN"):
        # только проверка в облаке GitHub: без ключа общий лимит запросов на адрес машины часто исчерпан
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    status, _, body = netutil.http_get(f"https://api.github.com/repos/{repo}/releases/latest", proxy_port=proxy_port,
                                       timeout=20, max_bytes=2 * 1024 * 1024, headers=headers)
    if status != 200:
        raise DpiError(f"GitHub не ответил ({status}) — попробуй позже или включи VPN")
    return json.loads(body.decode("utf-8", "replace"))


def _pick_asset(release: dict, patterns: list[str]) -> str:
    assets = release.get("assets") or []
    for pat in patterns:
        for a in assets:
            if re.search(pat, a.get("name", ""), re.I):
                return a.get("browser_download_url", "")
    return ""


ZAPRET_MARKERS = (os.path.join("bin", "winws2.exe"), os.path.join("bin", "winws.exe"))


def _extract(zip_path: str, dest: str, marker) -> str:
    """Распаковывает архив и возвращает папку, в которой лежит marker (например, bin/winws.exe;
    можно несколько — подойдёт любой)."""
    markers = (marker,) if isinstance(marker, str) else tuple(marker)
    tmp = dest + ".unpack"
    shutil.rmtree(tmp, ignore_errors=True)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(tmp)
    for root, _, files in os.walk(tmp):
        for mk in markers:
            rel = os.path.join(root, mk)
            if os.path.isfile(rel) or (os.sep not in mk and mk in files):
                return root
    shutil.rmtree(tmp, ignore_errors=True)
    raise DpiError("в архиве нет нужных файлов — возможно, изменился формат сборки")


def _swap_in(found: str, dest: str, version: str, keep: tuple[str, ...] = ()) -> None:
    saved = {}
    for rel in keep:
        p = os.path.join(dest, rel)
        if os.path.isfile(p):
            with open(p, "rb") as f:
                saved[rel] = f.read()
    old = dest + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.isdir(dest):
        os.replace(dest, old)
    shutil.move(found, dest)
    shutil.rmtree(dest + ".unpack", ignore_errors=True)
    shutil.rmtree(old, ignore_errors=True)
    for rel, data in saved.items():
        with open(os.path.join(dest, rel), "wb") as f:
            f.write(data)
    with open(os.path.join(dest, "version.txt"), "w", encoding="utf-8") as f:
        f.write(version)


# Запасной источник сборки Flowseal: точное зеркало SourceForge (копирует выпуски с GitHub). Им пользуемся,
# только если GitHub не открывается ни напрямую, ни через VPN (так было в июле 2026, когда аккаунт Flowseal
# приостановили). Программы из зеркала (winws.exe, драйвер WinDivert) берём, только если они побайтно
# совпадают с теми, что уже были проверены по GitHub: winws.exe работает с правами администратора,
# и подменённый файл в «зеркале» был бы опасен. Списки сайтов и стратегии (текстовые файлы) — обновляются.
ZAPRET_MIRROR = "https://sourceforge.net/projects/flowseal.mirror/files/latest/download"
HASHES_FILE = "zapret_verified.json"  # хеши программ из последней сборки, проверенной по GitHub
_BINARY = re.compile(r"\.(exe|sys|dll|lua)$", re.I)  # lua — скрипты zapret2: winws2 выполняет их с правами администратора


def _sha256(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _asset_digest(release: dict, url: str) -> str:
    """Контрольная сумма файла, которую показывает сам GitHub (поле digest: «sha256:…»)."""
    for a in release.get("assets") or []:
        if a.get("browser_download_url") == url:
            d = str(a.get("digest") or "")
            return d.split(":", 1)[1].lower() if d.lower().startswith("sha256:") else ""
    return ""


def _binary_hashes(folder: str) -> dict[str, str]:
    out = {}
    for root, _, files in os.walk(folder):
        for name in files:
            if _BINARY.search(name):
                full = os.path.join(root, name)
                out[os.path.relpath(full, folder).replace(os.sep, "/").lower()] = _sha256(full)
    return out


def _load_verified(paths: DpiPaths) -> dict[str, str]:
    try:
        with open(os.path.join(paths.data_dir, HASHES_FILE), encoding="utf-8") as f:
            data = json.load(f)
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_verified(paths: DpiPaths, hashes: dict[str, str]) -> None:
    try:
        with open(os.path.join(paths.data_dir, HASHES_FILE), "w", encoding="utf-8") as f:
            json.dump(hashes, f, ensure_ascii=False, indent=1, sort_keys=True)
    except OSError:
        pass


def missing_files(paths: DpiPaths, which: str) -> list[str]:
    """1.35: каких файлов скачанной сборки не хватает (обычно их удалил антивирус: WinDivert64.sys, winws.exe,
    ciadpi.exe). Ничего не скачано — пусто (это не поломка, а «ещё не скачан»)."""
    if which == "zapret":
        if not os.path.isdir(paths.zapret_dir):
            return []
        verified = _load_verified(paths)
        if verified:
            return sorted(rel for rel in verified if not os.path.isfile(os.path.join(paths.zapret_dir, *rel.split("/"))))
        return [] if paths.zapret_installed() or not os.path.isdir(os.path.join(paths.zapret_dir, "bin")) else ["bin/winws.exe"]
    if os.path.isfile(os.path.join(paths.byedpi_dir, "version.txt")) and not paths.byedpi_installed():
        return [os.path.basename(paths.ciadpi)]
    return []


def looks_quarantined(error: str) -> bool:
    """Ошибка запуска похожа на работу антивируса (Windows: ошибка 225 «файл содержит вирус»)."""
    low = (error or "").lower()
    return any(w in low for w in ("winerror 225", "error 225", "virus", "вирус", "potentially unwanted"))


def download_zapret(paths: DpiPaths, proxy_port: int | None = None, release: dict | None = None) -> str:
    try:
        release = release or latest_release(ZAPRET_REPO, proxy_port)
    except Exception as exc:
        try:
            return download_zapret_mirror(paths, proxy_port)
        except DpiError as mirror_exc:
            raise DpiError(f"{exc}; запасное зеркало: {mirror_exc}") from exc
        except Exception:
            raise exc
    tag = str(release.get("tag_name") or "").lstrip("vV")
    url = _pick_asset(release, [r"\.zip$"]) or release.get("zipball_url") or ""
    if not url:
        raise DpiError("в выпуске zapret нет архива")
    zip_path = os.path.join(paths.data_dir, "zapret_download.zip")
    netutil.download_file(url, zip_path, proxy_port=proxy_port, timeout=120)
    want = _asset_digest(release, url)
    if want and _sha256(zip_path) != want:
        os.remove(zip_path)
        raise DpiError("архив zapret не совпал с контрольной суммой на GitHub — не ставлю его")
    found = _extract(zip_path, paths.zapret_dir, ZAPRET_MARKERS)
    hashes = _binary_hashes(found)
    _swap_in(found, paths.zapret_dir, tag)
    os.remove(zip_path)
    _save_verified(paths, hashes)  # эти программы пришли с GitHub — по ним проверяем зеркало
    return tag


def download_zapret_mirror(paths: DpiPaths, proxy_port: int | None = None, url: str = ZAPRET_MIRROR) -> str:
    """Сборка Flowseal из запасного зеркала. Программы внутри должны совпасть с уже проверенными."""
    verified = _load_verified(paths)
    if not verified and os.path.isfile(os.path.join(paths.zapret_dir, "bin", "winws.exe")):
        # уже стоящая сборка когда-то скачана программой с GitHub — её программы и считаем проверенными
        verified = {k: v for k, v in _binary_hashes(paths.zapret_dir).items()}
        _save_verified(paths, verified)
    if not verified:
        raise DpiError("GitHub недоступен, а с зеркала программы с правами администратора без проверки не ставлю — "
                       "включи VPN и повтори")
    zip_path = os.path.join(paths.data_dir, "zapret_mirror.zip")
    netutil.download_file(url, zip_path, proxy_port=proxy_port, timeout=120)
    try:
        found = _extract(zip_path, paths.zapret_dir, ZAPRET_MARKERS)
    finally:
        try:
            os.remove(zip_path)
        except OSError:
            pass
    got = _binary_hashes(found)
    strange = sorted(k for k, v in got.items() if verified.get(k) != v)
    if strange:
        shutil.rmtree(found, ignore_errors=True)
        shutil.rmtree(paths.zapret_dir + ".unpack", ignore_errors=True)
        raise DpiError("в зеркале другие программы, чем на GitHub (" + ", ".join(strange[:3]) +
                       ") — не ставлю; обновлю, когда GitHub откроется")
    tag = ""
    for root, _, files in os.walk(found):  # версия сборки — в service.bat («set "LOCAL_VERSION=1.10.4"»)
        if "service.bat" in files:
            try:
                with open(os.path.join(root, "service.bat"), encoding="utf-8", errors="replace") as f:
                    m = re.search(r'LOCAL_VERSION=([0-9][0-9A-Za-z.\-]*)', f.read())
                tag = m.group(1) if m else ""
            except OSError:
                pass
            break
    _swap_in(found, paths.zapret_dir, tag or "mirror")
    return tag or "mirror"


def download_byedpi(paths: DpiPaths, proxy_port: int | None = None, release: dict | None = None) -> str:
    release = release or latest_release(BYEDPI_REPO, proxy_port)
    tag = str(release.get("tag_name") or "").lstrip("vV")
    url = _pick_asset(release, [r"x86_64.*w64.*\.zip$", r"w64.*\.zip$", r"win.*64.*\.zip$", r"win.*\.zip$"])
    if not url:
        raise DpiError("в выпуске ByeDPI нет сборки для Windows")
    zip_path = os.path.join(paths.data_dir, "byedpi_download.zip")
    netutil.download_file(url, zip_path, proxy_port=proxy_port, timeout=120)
    found = _extract(zip_path, paths.byedpi_dir, os.path.basename(paths.ciadpi))
    _swap_in(found, paths.byedpi_dir, tag)
    os.remove(zip_path)
    return tag


# ---------- проверка YouTube и Discord ----------

def _socks_connect(host: str, port: int, socks_port: int, timeout: float) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise OSError("прокси ByeDPI не ответил")
    hb = host.encode("idna")
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big"))
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        s.close()
        raise OSError("прокси ByeDPI не смог соединиться")
    atyp = head[3]
    rest = {1: 4, 4: 16}.get(atyp)
    if rest is None:
        rest = s.recv(1)[0]
    s.recv(rest + 2)
    return s


def https_probe(host: str, path: str, want: int, socks_port: int | None = None, timeout: float = 8.0,
                port: int = 443) -> dict:
    """Открывает https://host/path напрямую или через SOCKS5 и читает до want байт.
    Возвращает {"ok", "bytes", "ms", "kbps", "detail"}."""
    t0 = time.perf_counter()
    got = 0
    try:
        raw = _socks_connect(host, port, socks_port, timeout) if socks_port else \
            socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        ctx = netutil.ssl_context()
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {netutil.BROWSER_UA}\r\n"
                       "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").encode())
            deadline = t0 + timeout
            head = b""
            while got < want and time.perf_counter() < deadline:
                chunk = s.recv(65536)
                if not chunk:
                    break
                if not head:
                    head = chunk[:16]
                got += len(chunk)
    except Exception as exc:  # noqa: BLE001 — любая сетевая ошибка значит «не открывается»
        return {"ok": False, "bytes": got, "ms": None, "kbps": 0, "detail": netutil.human_error(exc)}
    ms = round((time.perf_counter() - t0) * 1000)
    if not got:
        return {"ok": False, "bytes": 0, "ms": ms, "kbps": 0, "detail": "сервер ничего не прислал"}
    kbps = round(got / 1024 / max(0.001, ms / 1000))
    complete = got >= want or ms < timeout * 1000 - 200
    return {"ok": complete, "bytes": got, "ms": ms, "kbps": kbps,
            "detail": "" if complete else "очень медленно — похоже на замедление"}


def check_targets(socks_port: int | None = None, targets: tuple[str, ...] = ("youtube", "discord"),
                  timeout: float = 8.0, checks: dict | None = None) -> dict:
    """{"youtube": {"ok", "kbps", "detail"}, "discord": {...}} — открываются ли сервисы этим путём."""
    checks = checks or CHECKS
    out = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = {t: [pool.submit(https_probe, h, p, n, socks_port, timeout) for h, p, n in checks[t]] for t in targets}
        for t, fl in futs.items():
            res = [f.result() for f in fl]
            ok = all(r["ok"] for r in res)
            bad = next((r for r in res if not r["ok"]), None)
            out[t] = {"ok": ok, "kbps": max(r["kbps"] for r in res), "detail": "" if ok else bad["detail"]}
    return out


def score(result: dict) -> tuple:
    """Чем больше, тем лучше: сначала сколько сервисов работает, потом скорость YouTube."""
    yt, dc = result.get("youtube") or {}, result.get("discord") or {}
    return (int(bool(yt.get("ok"))) + int(bool(dc.get("ok"))), int(bool(yt.get("ok"))), yt.get("kbps") or 0)


# ---------- запуск ----------

def _popen_kwargs() -> dict:
    if IS_WINDOWS:
        return {"creationflags": 0x08000000}  # CREATE_NO_WINDOW
    return {}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ByeDpiRunner:
    """ByeDPI как локальный SOCKS5-прокси на 127.0.0.1."""

    def __init__(self, paths: DpiPaths):
        self.paths = paths
        self.proc: subprocess.Popen | None = None
        self.port = 0
        self.args: list[str] = []
        self.bind_ip = ""  # в режиме TUN без отбора по программам — адрес основного адаптера

    def start(self, args: str | list[str], port: int | None = None) -> int:
        self.stop()
        if not self.paths.byedpi_installed():
            raise DpiError("ByeDPI ещё не скачан")
        self.port = port or free_port()
        self.args = args.split() if isinstance(args, str) else list(args)
        cmd = [self.paths.ciadpi, "-i", "127.0.0.1", "-p", str(self.port)] + self.args
        if self.bind_ip:
            cmd += ["-I", self.bind_ip]
        # 1.33: ошибки — во временный файл, а не в трубу: трубу никто не читает, и когда она заполнялась,
        # ByeDPI замирал (YouTube переставал грузиться через час-другой)
        import tempfile
        err_file = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(cmd, cwd=self.paths.byedpi_dir, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=err_file, **_popen_kwargs())
        deadline = time.time() + 5
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err_file.seek(0)
                err = err_file.read()[-4000:].decode("utf-8", "replace").strip()[-200:]
                err_file.close()
                raise DpiError(f"ByeDPI не запустился: {err or f'код выхода {self.proc.returncode}'}")
            with socket.socket() as s:
                s.settimeout(0.3)
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    err_file.close()  # процесс пишет в свою копию дескриптора; файл удалится, когда он закроется
                    return self.port
            time.sleep(0.1)
        raise DpiError("ByeDPI не начал принимать соединения")

    def alive(self) -> bool:
        return bool(self.proc and self.proc.poll() is None)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None


class ZapretRunner:
    """Запуск winws.exe. В Windows — через помощника с правами администратора (один запрос на сеанс)."""

    NAME = "zapret"

    NO_IFACE_WITH_TUN = ("zapret не запущен: не удалось найти основной адаптер сети, а без него zapret ломает "
                         "сайты внутри VPN (TUN) — Google, «неподдерживаемый протокол». С подключением «Только порты» zapret работает.")

    def __init__(self, paths: DpiPaths, helper, iface=None, tun_on=None):
        self.paths = paths
        self.helper = helper  # elevated.AdminHelper
        self.iface = iface  # () -> номер настоящего адаптера (0 — неизвестен); см. with_iface
        self.tun_on = tun_on  # () -> работает ли сейчас адаптер VPN (TUN)
        self.running_name = ""
        self.running_iface = 0
        self.no_extra_exclude = False  # 1.36.2: сборка не приняла исключения в каждом профиле — запускать как есть
        self.exclude_ips: list[str] = []  # 1.36.3: адреса VPN-серверов (для zapret2 — прямо в параметрах профилей)
        self._lock = threading.Lock()

    @staticmethod
    def with_iface(args: list[str], index: int) -> list[str]:
        """1.32.1: zapret — только на настоящем адаптере. Иначе winws «чинит» и пакеты на адаптере VPN (TUN):
        соединения внутри туннеля ломаются (Google — «неподдерживаемый протокол»). Свой фильтр сборки не трогаем."""
        if index <= 0 or any(a.startswith(("--wf-iface", "--wf-raw")) for a in args):
            return list(args)
        return [f"--wf-iface={int(index)}"] + list(args)  # общая настройка — до первого профиля (--new)

    def start(self, strategy: dict) -> None:
        from .elevated import AdminError
        with self._lock:
            if not self.paths.zapret_installed():
                raise DpiError("zapret ещё не скачан")
            ensure_list_files(strategy["args"])
            index = 0
            if self.iface:
                try:
                    index = int(self.iface() or 0)
                except (OSError, ValueError, TypeError):
                    index = 0
            if not index and self.tun_on and self.tun_on():
                # 1.34: без привязки к адаптеру winws обрабатывает и пакеты внутри туннеля — лучше не запускать
                raise DpiError(self.NO_IFACE_WITH_TUN)
            plain = self.with_iface(strategy["args"], index)
            if self.no_extra_exclude:
                args = plain
            elif self.paths.winws_kind == "winws2":
                args = self.with_iface(exclude_ips_every_profile(strategy["args"], self.exclude_ips), index)
            else:
                args = self.with_iface(exclude_every_profile(strategy["args"]), index)
            try:
                r = self.helper.start(self.NAME, self.paths.winws_kind, args, os.path.dirname(self.paths.winws))
                if not r.get("ok") and args != plain and "ipset" in str(r.get("error") or "").lower():
                    # 1.36.2: у владельца zapret2 (winws2 1.0.7) не принял файл исключений, дописанный в каждый профиль
                    # («failed to register ipset»). Тогда — как раньше, исключение только там, где его поставила сборка.
                    self.no_extra_exclude = True
                    r = self.helper.start(self.NAME, self.paths.winws_kind, plain, os.path.dirname(self.paths.winws))
            except AdminError as exc:
                raise DpiAdminError(str(exc)) from exc
            if not r.get("ok"):
                raise DpiError(f"zapret не запустился: {winws_error(str(r.get('error') or ''))}")
            self.running_name = strategy["name"]
            self.running_iface = index

    def alive(self) -> bool:
        return bool(self.running_name) and bool(self.helper.status(self.NAME).get("running"))

    def stop(self) -> None:
        with self._lock:
            self.running_name = ""
            self.helper.stop(self.NAME)

    def shutdown(self) -> None:
        self.stop()
