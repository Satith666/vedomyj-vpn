"""Настройки программы (data/settings.json)."""

from __future__ import annotations

import copy
import json
import os
import threading
import time

DEFAULTS: dict = {
    "subscription_url": "",
    "user_agent": "v2rayN/7.13.8",
    "mode": "vpn",
    "ru_direct": True,
    "block_quic": True,       # в режиме TUN: QUIC мимо российских сайтов блокируется (через VPN он лагает)
    "routing_v2": False,      # переход на «всё через VPN» по умолчанию уже сделан
    "proxy_list": "",
    "direct_list": "",
    "block_list": "",
    "ping_host": "www.gstatic.com",
    "ping_path": "/generate_204",
    "socks_port": 10808,
    "http_port": 10809,
    "system_proxy": True,
    "allow_lan": False,
    # доступ из домашней сети: отдельные порты и логин с паролем, чтобы чужие в той же Wi-Fi не пользовались VPN
    "lan_socks_port": 10810, "lan_http_port": 10811, "lan_auth": True, "lan_user": "", "lan_pass": "",
    "autopilot": True,
    "auto_update_hours": 6,
    "auto_connect_on_start": False,
    "last_server_key": "",
    "proxy_backup": None,
    "proxy_backup_port": None,
    "last_sub_update": 0,
    "results": {},
    # [{"id", "name", "url", "title", "usage": {...}, "last_update", "user_agent"}]
    "subscriptions": [],
    "manual_links": [],
    "theme": "dark",
    "sort": "ping",
    "collapsed": [],
    "hwid": "",
    "lang": "ru",
    "icon": "monogram",
    "game_mode": False,
    "autostart": False,
    "geo_update_hours": 12,
    "core_update_hours": 168,
    "dpi_update_hours": 24,
    # режим TUN, защита от утечек, шифрование DNS (блокировки рекламы с 1.31 нет — её настройки не читаются)
    "tun_enabled": False, "tun_engine": "auto", "tun_engine_auto": "", "leak_protection": True,
    "tun_compat": False,  # 1.39: совместимость с Twingate, Tailscale и т.п. — их сети (100.64.0.0/10) и DNS мимо туннеля
    "dns_encrypted": False,
    "mask_auto": True,
    "fp_auto": True,      # лестница: подбор отпечатка TLS (firefox, safari…), если сервер не отвечает
    "data_watch": True,   # сторож данных: «уходит, но не приходит» — проверить, идут ли данные
    "net_memory": True,   # память сетей: что работало у этого провайдера или в этой сети Wi-Fi
    "net_ways": {},       # хеш сети → {"server", "fp", "mask", "at"}
    "cert_pins": {},      # ключ сервера → SHA-256 его сертификата (серверы «не проверять сертификат», см. certpin.py)
    "engine_pick": "auto",  # «Движок» на главной: auto, xray, hy2 (Hysteria2), singbox (TUIC, AnyTLS), awg (AmneziaWG)
    "awg_auto_engine": True,  # 1.30: нет программы AmneziaWG — скачать официальный движок и распаковать без установки
    "awg_engine_ver": "",
    "last_awg_key": "",     # какой конфиг AmneziaWG был включён (чтобы показать его после перезапуска программы)
    "background": True,  # закрыл окно — программа работает дальше, значок у часов
    "background_hint_shown": False,
    "hotspot_ssid": "", "hotspot_pass": "",  # раздача VPN по Wi-Fi
    "whitelist_auto": True,  # сам замечать белые списки и переходить на подходящий сервер
    "stall_check": True,      # «16 КБ»: лучшие серверы качают 64 КБ, обрывающиеся уходят вниз (ladder.stall_check)
    "family_dht": True,       # «Семья»: посылки сами — через сеть торрентов (BEP 44), текстом — всегда тоже
    "foreign_dpi_auto": True,  # 1.36.3: Zapret программы включён — чужой zapret / GoodbyeDPI останавливать самому
    "admin_task": True,   # 1.39.3: по умолчанию включено — разрешение Windows спрашивается один раз
    "admin_task_v2": False,  # 1.39.3: переход «спрашивать разрешение один раз» уже сделан  # 1.36.3: не спрашивать разрешение Windows каждый раз (помощник в Program Files + задача)
    "proto_auto_rotate": False,  # 1.36: все варианты своего протокола перестали работать — сам сменить диалект (вход по ключу)
    "exp_proto": False,       # эксперимент: свой протокол VEDOMYJ (шифрование VLESS + свой диалект) — кнопка у своего сервера и «Авто»
    "exp_xdns": False,        # эксперимент: DNS-туннель через свой домен (Xray XDNS) — кнопка у своего сервера и место в «Авто»
    "warp_fallback": True,    # «Авто»: серверы не работают — временно свой бесплатный WARP во встроенном ядре (warpauto.py)
    "auto_scope": "",        # «Автонастройка ▾»: id подписки, где искать лучший сервер ("" — во всех; «Авто» держится её)
    "wl_priority": False,    # галочка «Белые списки» на главном: сначала серверы для их обхода
    "wl_muted": "",          # галочку сняли, когда списки замечены сами: в этой сети (хеш) сама не включается
    # свои маршруты: "svc:<сервис>" или "site:<домен>" → {"via": "server"|"custom"|"dpi"|"proxy"|"direct"|"block", …}
    # (у сервисов «через VPN / напрямую / блок» — в списках proxy_list, direct_list, block_list)
    "routes": {},
    # автоподбор для сайтов: новый сайт не открывается напрямую — сам уходит в VPN, закрыт для страны — на другой сервер
    "auto_routes": True, "auto_sites": {}, "auto_seen": {}, "auto_stall": True, "auto_ask_direct": True,
    "failover": True,  # запасной сервер внутри ядра: при сбое основного — мгновенно через него
    "app_update": True, "app_update_hours": 24, "app_update_checked": 0, "app_update_info": {},  # обновление программы
    "encrypt_data": True,  # подписки, серверы и пароли на диске — зашифрованы (Windows, только этот пользователь)
    "pin_hash": "", "pin_salt": "", "pin_lock_minutes": 0,  # пин-код на открытие окна программы
    "hotkey_enabled": True, "hotkey": "Ctrl+Alt+V",  # горячая клавиша «включить/выключить VPN»
    "server_hist": {},  # история качества серверов по часам суток: {ключ: [[работал, нет] × 24]}
    "traffic_days": {},  # трафик по дням: {"2026-11-13": {"vpn": байт, "direct": байт}}
    "smart_notices": True,  # «Сервер упал — переключился на X» и т. п. — коротким сообщением
    "kill_switch": False,  # VPN сломался — «через VPN» никуда, а не напрямую (в чужом Wi-Fi включается сам)
    # профили сетей: в чужом (открытом) Wi-Fi — VPN сам, всё через VPN и kill switch
    "net_profiles": True, "net_trusted": [], "net_untrusted": [],
    "sub_alerts": True, "sub_alerts_sent": {},  # предупреждать: подписка скоро закончится, мало трафика
    # приложения: имя процесса → маршрут ({"via": …} как у сайтов); торренты — напрямую, через VPN или блок
    "app_routes": {}, "torrent_route": "direct",
    # свои серверы (адрес, порт, имя для входа, ключи друзей) — без паролей
    "vps_hosts": [],
    # свой репозиторий на GitHub — куда «Сообщить об ошибке» открывает заявку (если адрес не вшит при сборке)
    "github_repo": "",
    # проверка сертификатов: когда последний раз смотрели системное хранилище и что нашли
    "cert_watch": True,
    # свои прокси: [{"id", "name", "type": "socks"|"http", "tls", "host", "port", "user", "pass", "chain", "check"}]
    "proxies": [],
    "tg_route": True, "tg_server": "", "tg_checked_at": 0,  # 1.36: Telegram-путь — самый быстрый для Telegram сервер
    "multi_enabled": True, "multi_map": {}, "multi_checked_at": 0,  # Мультисервер: сервис → ключ сервера  # маскировка включается сама для серверов, которым она помогает
    # обход замедлений YouTube и Discord
    "dpi_bg_pick": True,  # 1.32: стратегии zapret и ByeDPI подбираются в фоне, автонастройка их не ждёт
    # 1.32: главный способ ускорения ("" — по старым ключам ниже: zapret) и «переключаться при неудаче»;
    # accel_core — «Без VPN» с ByeDPI или WARP: ядро без сервера ведёт YouTube и Discord
    "dpi_main": "", "dpi_fallback": True, "accel_core": True,
    "zapret_enabled": True, "zapret_strategy": "", "zapret_results": [], "zapret_tested_at": 0,
    "byedpi_role": "backup", "byedpi_strategy": "", "byedpi_custom": "", "byedpi_results": [], "byedpi_tested_at": 0,
    "dpi_youtube": True, "dpi_discord": True, "dpi_steam": False, "dpi_custom": "", "dpi_networks": {}, "last_dpi_check": 0,
    "last_geo_check": 0,
    "last_core_check": 0,
    # защита (protect.py): предохранители способов, автооткат изменений, безопасный запуск
    "fuses_enabled": True, "fuses": {}, "guard_rollback": True, "safe_start": True,
    # сбор ошибок (collect.py): до какого времени собирать, когда начали, последний отчёт
    "collect_until": 0, "collect_started": 0, "collect_report": "",
}


# секреты: на диске хранятся зашифрованными (см. secure.py), если включено «encrypt_data»
SECRET_KEYS = ("subscriptions", "manual_links", "proxies", "lan_user", "lan_pass", "hotspot_pass",
               "subscription_url", "vps_hosts", "family")


SAVE_TRIES = 20  # повторов замены файла настроек (по 0,1 с)


class Settings(dict):
    def __init__(self, path: str):
        super().__init__(copy.deepcopy(DEFAULTS))  # глубокая копия: списки не должны быть общими
        self.path = path
        self._save_lock = threading.RLock()  # 1.35.2: два потока писали один settings.json.tmp → WinError 32
        # поверх сохранённых значений на один запуск (безопасный запуск выключает необязательную автоматику);
        # на диск overlay не попадает: save() пишет настоящие значения
        self.overlay: dict = {}
        self.secure_failed = False  # секреты зашифрованы, но расшифровать не вышло (другой компьютер/пользователь)
        self._secure_raw = ""
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    self.update({k: v for k, v in data.items() if k in DEFAULTS})
                    if isinstance(data.get("_secure"), str):
                        self._load_secure(data["_secure"])
            except (OSError, ValueError):
                pass

    def __getitem__(self, key):
        if self.overlay and key in self.overlay:
            return self.overlay[key]
        return super().__getitem__(key)

    def get(self, key, default=None):
        if self.overlay and key in self.overlay:
            return self.overlay[key]
        return super().get(key, default)

    def _load_secure(self, raw: str) -> None:
        from . import secure
        try:
            blob = json.loads(secure.decode(raw))
            self.update({k: v for k, v in blob.items() if k in SECRET_KEYS})
        except (secure.SecureError, ValueError):
            self.secure_failed = True
            self._secure_raw = raw

    def save(self) -> None:
        # снимок — тоже под замком: иначе поток со старым снимком мог записать его поверх более нового
        with self._save_lock:
            self._save_locked()

    def _save_locked(self) -> None:
        from . import secure
        out = dict(self)
        if self.get("encrypt_data", True) and secure.available():
            blob = {k: out.pop(k) for k in SECRET_KEYS if k in out}
            # главное — подписки, серверы и прокси (пароли раздачи программа создаёт заново сама)
            empty = all(not blob.get(k) for k in ("subscriptions", "manual_links", "proxies", "vps_hosts"))
            if self.secure_failed and empty:
                out["_secure"] = self._secure_raw  # не затираем то, что не смогли прочитать
            else:
                out["_secure"] = secure.encode(json.dumps(blob, ensure_ascii=False))
                self.secure_failed = False
        text = json.dumps(out, ensure_ascii=False, indent=2)
        tmp = f"{self.path}.{os.getpid()}.{threading.get_ident()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        for i in range(SAVE_TRIES):
            try:
                os.replace(tmp, self.path)
                return
            except PermissionError:
                # Windows: файл на миг держит антивирус или индексатор
                if i == SAVE_TRIES - 1:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    raise
                time.sleep(0.1)
