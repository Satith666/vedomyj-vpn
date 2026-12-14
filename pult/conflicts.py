"""1.35: что на компьютере мешает программе — чужой обход замедлений (zapret, GoodbyeDPI) и другие VPN-программы.

Два WinDivert сразу (свой zapret и чужой) портят друг другу пакеты: YouTube то открывается, то нет, а человек
видит «ускорение не работает». Другой VPN перехватывает маршруты, и сайты идут не через программу.
Чужой обход программа может остановить сама (через помощника с правами: только службы и процессы из списка ниже,
никаких путей и имён со стороны). Другие VPN — только называет: закрыть их человек решает сам.
"""

from __future__ import annotations

import json
import os
import subprocess

# Системные команды Windows (tasklist, sc, PowerShell) отвечают в кодировке консоли (cp866 в русской Windows).
# Без явной кодировки Python читает их как cp1251, на байте 0x98 («Ш») поток чтения падает, и .stdout = None.
CONSOLE_ENC = "oem" if os.name == "nt" else "utf-8"

IS_WINDOWS = os.name == "nt"
NO_WINDOW = 0x08000000

from .admin_helper import FOREIGN_DPI_EXES as DPI_EXES, FOREIGN_DPI_SERVICES as DPI_SERVICES  # noqa: E402

# чужой обход замедлений: процессы и службы (Flowseal ставит службу «zapret», GoodbyeDPI — «GoodbyeDPI»)
# другие VPN-клиенты: имя процесса → как назвать человеку
VPN_EXES = {
    "happ.exe": "Happ", "v2rayn.exe": "v2rayN", "nekoray.exe": "NekoRay", "nekobox.exe": "NekoBox",
    "hiddify.exe": "Hiddify", "throne.exe": "Throne", "amneziavpn.exe": "AmneziaVPN", "outline.exe": "Outline",
    "clash-verge.exe": "Clash Verge", "clash verge.exe": "Clash Verge", "mihomo-party.exe": "Mihomo Party",
    "karing.exe": "Karing", "v2raytun.exe": "v2RayTun", "invisible man - xray.exe": "Invisible Man",
    "windscribe.exe": "Windscribe", "protonvpn.exe": "Proton VPN", "nordvpn.exe": "NordVPN",
    "expressvpn.exe": "ExpressVPN", "openvpn-gui.exe": "OpenVPN", "wireguard.exe": "WireGuard",
}

# Программы, которые ставят свой адаптер и забирают себе DNS (корпоративный доступ, «сети между компьютерами»).
# В TUN защита от утечек закрывает DNS всем, кроме программы, — их DNS перестаёт отвечать, и сайты встают
# (Telegram при этом работает: он ходит по адресам, без DNS).
DNS_TAKERS = {
    "twingate.exe": "Twingate", "twingate.service.exe": "Twingate", "tailscale-ipn.exe": "Tailscale",
    "tailscaled.exe": "Tailscale", "zerotier_desktop_ui.exe": "ZeroTier", "zerotier-one_x64.exe": "ZeroTier",
    "cloudflare warp.exe": "Cloudflare WARP", "warp-svc.exe": "Cloudflare WARP",
    "csc_ui.exe": "Cisco Secure Client", "vpnui.exe": "Cisco AnyConnect", "forticlient.exe": "FortiClient",
    "pangpa.exe": "GlobalProtect", "pangps.exe": "GlobalProtect", "pulsesecure.exe": "Ivanti Secure Access",
    "radmin_vpn.exe": "Radmin VPN", "hamachi-2-ui.exe": "Hamachi", "ksde.exe": "Kaspersky VPN",
    "adguardvpn.exe": "AdGuard VPN", "netbird-ui.exe": "NetBird", "netbird.exe": "NetBird",
}
VPN_EXES.update(DNS_TAKERS)  # 1.39: они тоже «другой VPN» — видны в «!» и в «Отладке»


def _ps(cmd: str, timeout: float = 20.0) -> str:
    try:
        return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True,
                              text=True, encoding=CONSOLE_ENC, errors="replace", timeout=timeout,
                              creationflags=NO_WINDOW).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _json_list(text: str) -> list:
    try:
        data = json.loads(text) if text.strip() else []
    except ValueError:
        return []
    return data if isinstance(data, list) else [data] if isinstance(data, dict) else []


def processes(names: tuple[str, ...]) -> list[dict]:
    """[{"name", "pid", "path"}] запущенных процессов с этими именами (без регистра)."""
    if not IS_WINDOWS or not names:
        return []
    flt = " or ".join(f"Name='{n}'" for n in names if "'" not in n)
    out = _ps(f'Get-CimInstance Win32_Process -Filter "{flt}" -ErrorAction SilentlyContinue | '
              "Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress")
    return [{"name": str(x.get("Name") or "").lower(), "pid": int(x.get("ProcessId") or 0),
             "path": str(x.get("ExecutablePath") or "")} for x in _json_list(out)]


def services(names: tuple[str, ...]) -> list[str]:
    """Имена запущенных служб из списка."""
    if not IS_WINDOWS:
        return []
    lst = ",".join(f"'{n}'" for n in names)
    out = _ps(f"Get-Service -Name {lst} -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -eq 'Running' }} | "
              "ForEach-Object { $_.Name }")
    want = {n.lower(): n for n in names}
    return [want[ln.strip().lower()] for ln in out.splitlines() if ln.strip().lower() in want]


def _own(path: str, own_dirs: list[str]) -> bool:
    p = os.path.normcase(os.path.abspath(path)) if path else ""
    return bool(p) and any(p.startswith(os.path.normcase(os.path.abspath(d)) + os.sep) for d in own_dirs if d)


def scan(own_dirs: list[str], own_pids=(), own_unknown: bool = False) -> dict:
    """{"dpi": [названия чужого обхода], "dpi_pids": [...], "services": [...], "vpn": [названия VPN]}.
    Свои процессы (из папок программы) не считаются.
    1.35.1: путь к процессу с правами администратора обычной программе не виден (пустой) — а свой zapret как раз
    такой. Поэтому процесс без пути — свой, если его номер в own_pids (его дал помощник), или если свой zapret
    работает, а номер неизвестен (own_unknown). Иначе в 1.35.0 свой zapret показывался как «чужой»."""
    procs = processes(DPI_EXES + tuple(VPN_EXES))

    def foreign(p) -> bool:
        if p["path"]:
            return not _own(p["path"], own_dirs)
        return p["pid"] not in set(own_pids) and not own_unknown
    dpi = [p for p in procs if p["name"] in DPI_EXES and foreign(p)]
    vpn = sorted({VPN_EXES[p["name"]] for p in procs if p["name"] in VPN_EXES})
    svcs = services(DPI_SERVICES)
    names = sorted({"GoodbyeDPI" if p["name"] == "goodbyedpi.exe" else "zapret" for p in dpi} | set(svcs))
    return {"dpi": names, "dpi_pids": [p["pid"] for p in dpi], "services": svcs, "vpn": vpn}


def vpn_adapters(own_name: str = "VedomyjVPN") -> list[str]:
    """Включённые адаптеры туннелей других VPN (описания). Свой адаптер TUN не считается."""
    if not IS_WINDOWS:
        return []
    from .tun import TUNNEL_RX
    out = _ps("Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and "
              f"$_.Name -ne '{own_name}' -and $_.InterfaceDescription -match '{TUNNEL_RX}' }} | "
              "ForEach-Object { $_.InterfaceDescription }")
    return sorted({ln.strip() for ln in out.splitlines() if ln.strip()})
