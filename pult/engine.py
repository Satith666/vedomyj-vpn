"""Мозг программы: подписка, тесты, подключение, автопилот, автонастройка. Без интерфейса — только события."""

from __future__ import annotations

import collections
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, quote, unquote

from . import (APP_VERSION, amneziawg, dialect, dnsrestore, unload, apps, certcheck, certpin, collect, countries, dispatcher, errorlog, family, journal, ladder, notworking, warpauto, protect, leaks, netprofile, netwatch, secure, update, dpi, elevated, happ, hotspot, i18n, netutil, proxies, routing,
               services, share, singbox, subscription, sysproxy, tester, tun, vps, xray)
from . import codes, conflicts, debugchain, geofile, links, schedule
from .links import Server, is_private_host, parse_link
from .settings import Settings
from .xray import Paths, XrayError, XrayProcess


class Busy(RuntimeError):
    pass


class Cancelled(RuntimeError):
    """Человек нажал «Стоп»."""


FULL_CHECK_BAT = "Полная проверка.bat"  # имя файла, не фраза окна


class Engine(ladder.LadderMixin, amneziawg.AwgMixin, dispatcher.DispatcherMixin, family.FamilyMixin,
             protect.ProtectMixin, collect.CollectMixin, notworking.NotWorkingMixin,
             dnsrestore.DnsRestoreMixin, warpauto.WarpAutoMixin):
    """События для интерфейса (notify(event, **data)) приходят из рабочих потоков:
    log, busy, servers, server, status, live, connections, services, service, summary, error, settings."""

    def __init__(self, app_dir: str, notify, data_dir: str | None = None):
        self.paths = Paths(app_dir, data_dir)
        self.settings = Settings(os.path.join(self.paths.data_dir, "settings.json"))
        if not self.settings.get("hwid"):
            # постоянный идентификатор этой программы для провайдера (как HWID у Happ)
            self.settings["hwid"] = secrets.token_hex(16)
        i18n.set_lang(self.settings.get("lang", "ru"))
        self._raw_notify = notify
        # журнал ошибок (data/errors.jsonl): падения кода, проблемы, итоги проверок — без ключей и адресов
        self.errors = errorlog.ErrorLog(self.paths.data_dir, scrub=self._scrub_secrets, app_dir=self.paths.app_dir)
        # журнал подключения: кто и почему подключил, переключил или отключил VPN
        self.journal = journal.Journal(self.paths.data_dir)
        self._ladder_init()
        self.problems: dict[str, dict] = {}
        self._standby_at = 0.0
        self._slow_count = 0
        self._hotswap_ok = True
        self.servers: list[Server] = []
        self.sub_objs: dict[str, subscription.Subscription] = {}
        self.sub_errors: dict[str, str] = {}
        self._dns_seen: dict[str, tuple[float, str]] = {}  # имя сервера → (когда проверено, адрес из защищённого DNS)
        self.ui_clients = 1  # сколько окон программы открыто (обновляет main.py); 1 — пока не знаем
        self.xray_ver: str | None = None
        self.current: Server | None = None
        self.connected = False
        self.kill_on = False  # kill switch: VPN сломался, «через VPN» закрыто, пока он не заработает
        self._kill_at = 0.0
        self.accel_core = False  # 1.32: «Без VPN» — ядро без сервера ведёт YouTube и Discord через ByeDPI или WARP
        self._accel_fail = 0
        self._warp_accel_ob: dict | None = None  # outbound WARP для ускорения (тег warpaccel)
        self._dpi_pause: dict[str, float] = {}  # способ ускорения → до какого времени его не пробовать (перестал работать)
        self.net_profile: dict = {}  # профиль текущей сети (см. «Профили сетей»)
        self._net_sig = None
        self._fm_warned: set[str] = set()  # кому уже подсказали обновить ядро ради fm / перебора портов
        self.tray_queue: collections.deque = collections.deque(maxlen=5)  # всплывающие сообщения у значка в трее
        self.ports: dict = {}
        self.geo_in_use = False
        self.proc = XrayProcess(self.paths, on_line=self._xray_line)
        self._busy = threading.Lock()
        self._conn_lock = threading.RLock()
        self.busy_text = ""
        self.busy_title = ""     # название задачи (busy_text меняется по ходу — это текущий шаг)
        self._bg_user = False    # задачу начал человек (её не вытесняет автоматика)
        self.stop_event = threading.Event()
        # Вторая очередь — короткие действия с VPN (подключить, отключить, сменить сервер, применить настройки).
        # Идёт параллельно с долгими задачами: пока подбирается zapret или качаются списки, VPN можно
        # включать и переключать. Само ядро запускается и останавливается под _conn_lock — по очереди.
        self._conn_busy = threading.Lock()
        self.conn_text = ""
        self.conn_title = ""
        self._conn_user = False
        self.conn_stop = threading.Event()
        self._lane = threading.local()
        self.logs: collections.deque = collections.deque(maxlen=500)
        self.live: dict = {"ping": None, "weak": False, "proxy_down": 0.0, "proxy_up": 0.0, "direct_down": 0.0, "direct_up": 0.0,
                           "exit_ip": "", "exit_loc": "", "direct_ping": None}
        self.connections: dict[str, dict] = {}
        self._apps_off = False  # ядро не поняло правила по процессам (старая версия) — приложения без своих маршрутов
        self.hotkey_state: dict = {"key": "", "ok": False, "supported": False}  # заполняет main.py (значок в трее)
        self.last_leaks: dict | None = None
        self.last_debug: dict | None = None  # 1.39: итог «Отладки»
        self.rescue = False                  # 1.39: безопасный режим (только на этот запуск)
        self.vpn_until = 0.0  # «VPN на время»: когда выключить
        self._traffic_dirty = 0
        self._hist_at = 0.0
        self.just_updated = ""  # main.py: только что поставлено обновление
        self.update_file: dict | None = None  # 1.33: найденный в «Загрузках» файл обновления (из Telegram)
        self._update_file_told = ""
        self.window_sizer = None  # 1.34.3: размер окна программы (pult/winsize.py; есть только в Windows)
        self.conflicts_on = conflicts.IS_WINDOWS  # 1.35: искать чужой zapret и другие VPN (в самопроверке — в своём тесте)
        self.hot_apply_on = True  # 1.34: менять настройки ядра на лету (_hot_apply); в самопроверке — в своём тесте
        self.geo_file: dict | None = None  # 1.34: найденный в «Загрузках» файл списков сайтов (из Telegram)
        self._geo_file_told = ""
        self._failover_off = False  # ядро не поняло балансировщик — без запасного сервера внутри ядра
        self._failover_tag = ""
        self._host_log: collections.deque = collections.deque(maxlen=20000)  # (время, адрес, куда пошёл) — для «починить сайт»
        self.service_results: dict = {}
        self._log_pos = 0
        self._ping_failures = 0
        self._stats_prev = None
        self._metrics_fail = 0
        self._metrics_empty = 0      # 1.35.2: опросов подряд, где страница метрик не показала ни байта
        self._metrics_crossed = False  # сверка со старым способом уже была для этого запуска ядра
        self._health_at = 0.0       # когда последний раз решали, проверять ли связь
        self._health_running = False
        self._rx_at = -1e9          # когда с сервера последний раз приходили данные (monotonic)
        self._ping_at = -1e9        # когда последний раз измерен пинг
        self._net_event_at = 0.0    # Windows сообщила о смене сети
        self._vpn_wanted = False    # идёт подключение VPN (до того, как connected станет True)
        self._tun_fail_times: dict[str, list[float]] = {}   # движок TUN → когда падал (_tun_failed)
        self._tun_skip: dict[str, tuple[float, str]] = {}   # движок TUN → (до какого времени пропускать, почему)
        self._tun_up_at = 0.0       # когда подключились в режиме TUN (0 — не в TUN)
        self._tail_lock = threading.Lock()
        self._vps_ask_lock = threading.Lock()  # 1.39.3: пароль от сервера в окне программы
        self._vps_ask = self._vps_ask_event = self._vps_ask_answer = None
        self._vps_ask_cancelled = False
        self._vps_last_output = ""
        self.fullcheck: dict | None = None  # 1.39.3: «Полная проверка» в окне программы
        self._dispatcher_init()     # диспетчер: можно ли автоматике трогать VPN (dispatcher.py)
        self._protect_init()        # предохранители, автооткат, безопасный запуск (protect.py)
        self._collect_init()        # «Сбор ошибок» (collect.py)
        self._nw_init()             # «Не работает» (notworking.py)
        self._tun_death_seen = False  # 1.36.3: падение движка TUN уже записано (ждём переподключения)
        self._dpi_starting = False  # 1.36.3: идёт включение ускорения при запуске программы
        self._warpauto_init()       # WARP во встроенном ядре: запасной путь и «WARP после VPN» (warpauto.py)
        self._fam_dht_init()        # «Семья»: посылки доставляются сами через сеть торрентов (family.py, dht.py)
        self._monitor = threading.Thread(target=self._monitor_loop, daemon=True)
        self._closing = False
        # обход замедлений: zapret и ByeDPI
        self.dpi_paths = dpi.DpiPaths(self.paths.bin_dir, self.paths.data_dir)
        self.tun_paths = tun.TunPaths(self.paths.bin_dir, self.paths.data_dir, self.paths.xray, self.paths.legacy_xray)
        # мост sing-box для TUIC и AnyTLS (без прав администратора) и AmneziaWG (своим клиентом)
        self.bridge = singbox.Bridge(self.paths, self.tun_paths.singbox, os.path.join(self.paths.data_dir, "bridge.json"))
        tester.SINGBOX_EXE = self.tun_paths.singbox
        self.awg = amneziawg.Runner(self.paths.data_dir)
        self.awg_active: Server | None = None
        # один помощник с правами администратора на сеанс: zapret и режим TUN
        self.admin = elevated.AdminHelper(app_dir, self.paths.data_dir, {
            "winws": self.dpi_paths.winws1, "winws2": self.dpi_paths.winws2, "singbox": self.tun_paths.singbox, "tun2proxy": self.tun_paths.tun2proxy,
            "xray": self.paths.xray, "xray_legacy": self.paths.legacy_xray},
            use_task=lambda: bool(self.settings.get("admin_task")), log=self.log)
        self.zapret = dpi.ZapretRunner(self.dpi_paths, self.admin, iface=tun.physical_ifindex,
                                        tun_on=lambda: bool(self.tun_active))
        self.byedpi = dpi.ByeDpiRunner(self.dpi_paths)
        self.dpi_mode = ""  # кто сейчас ведёт YouTube и Discord: "zapret", "byedpi", "warp" или "" (как всё остальное)
        self.dpi_errors: dict[str, str] = {}
        self.dpi_last: dict = {}
        self.dpi_supported = dpi.IS_WINDOWS  # winws работает только в Windows (в самопроверке подменяется)
        self._dpi_fail = 0
        self._dpi_watching = False
        self._auto_init()
        # режим TUN
        self.xray_normal = self.proc
        self.xray_admin = tun.ElevatedXray(
            self.admin, self.paths,
            lambda exe: "xray_legacy" if os.path.normcase(exe) == os.path.normcase(self.paths.legacy_xray) else "xray")
        self.tun_proc = tun.TunProcess(self.admin, self.tun_paths)
        self.tun_supported = tun.IS_WINDOWS  # адаптер TUN — только в Windows (в самопроверке подменяется)
        self.tun_active = ""  # движок, который сейчас работает: "xray", "singbox", "tun2proxy" или ""
        self.tun_error = ""
        self.tun_bind = ""
        self._tun_sig = None
        self._phys_ip = ""
        self._proxy_tags: list[str] = []
        self.whitelist_mode = False  # мобильный интернет пускает только на разрешённые сайты
        self.hotspot = {"on": False, "clients": 0, "via_tun": False, "error": ""}

    # ---------- служебное ----------

    def notify(self, event: str, **data) -> None:
        """События для интерфейса; тексты переводятся на выбранный язык."""
        if isinstance(data.get("text"), str) and event in ("error", "summary", "info", "busy"):
            data["text"] = i18n.tr(data["text"])
        self._raw_notify(event, **data)

    def log(self, text: str) -> None:
        # в журнале храним исходную строку, а переводим при показе — тогда после смены языка
        # старые строки тоже показываются на новом языке
        stamp = time.strftime("%H:%M:%S ")
        self.logs.append(stamp + text)
        self._raw_notify("log", text=stamp + i18n.tr(text))
        if self.settings.get("collect_until"):
            self._collect_add("log", text=text)

    def _scrub_secrets(self, text: str) -> str:
        """Для журнала ошибок: убрать ссылки, ключи, адреса и папку пользователя."""
        from . import diagnostics
        return diagnostics.scrub(text, diagnostics.secrets_of(self))

    def errors_state(self) -> dict:
        """Журнал ошибок для окна: записи (новые сверху), куда сообщать на GitHub, где лежит файл."""
        repo = errorlog.repo_from_url(update.UPDATE_URL) or errorlog.repo_from_url(self.settings.get("github_repo", ""))
        items = [dict(e, title=i18n.tr(e["title"]), detail=i18n.tr(e.get("detail", "")), where=i18n.tr(e.get("where", "")))
                 for e in self.errors.recent(100)]
        return {"items": items, "repo": repo, "file": self.errors.path}

    def logs_view(self) -> list[str]:
        """Журнал на текущем языке интерфейса."""
        return [ln[:9] + i18n.tr(ln[9:]) for ln in list(self.logs)]

    # ---------- проблемы (жёлтый значок в интерфейсе) ----------

    # 1.35: кнопка в карточке проблемы — только эти действия (окно шлёт их как обычные действия)
    PROBLEM_ACTIONS = {"sched_renew": "Продлить", "conflicts_stop": "Остановить", "dpi_redownload": "Скачать заново", "awg_from_file": "Взять из «Загрузок»",
                       "proto_rotate": "Сменить диалект"}

    def problem(self, key: str, title: str, detail: str = "", where: str = "", fix: str = "",
                level: str = "warn", action: str = "") -> None:
        """Программа не справляется с чем-то важным — показываем значок с объяснением.
        action — кнопка в карточке (из PROBLEM_ACTIONS), например «Остановить» для чужого zapret."""
        old = self.problems.get(key)
        self.problems[key] = {"key": key, "title": title, "detail": str(detail)[:600], "where": where, "fix": fix,
                              "level": level, "since": old["since"] if old else time.time(),
                              "count": (old["count"] + 1) if old else 1, "code": codes.code_for(key)}
        if action in self.PROBLEM_ACTIONS:
            self.problems[key]["action"] = {"act": action, "label": self.PROBLEM_ACTIONS[action]}
        if not old:
            self.log("Проблема: " + title + (f" — {detail}" if detail else ""))
            self.errors.record("problem", title, str(detail), where=key)
            self._collect_add("problem", key=key, title=title, detail=str(detail)[:600])
        self.notify("problems")

    def resolve(self, *keys: str) -> None:
        changed = False
        for key in keys:
            if key.endswith("*"):
                for k in [k for k in self.problems if k.startswith(key[:-1])]:
                    self.problems.pop(k, None)
                    changed = True
            elif self.problems.pop(key, None):
                changed = True
        if changed:
            self.notify("problems")

    def problems_list(self) -> list[dict]:
        out = []
        for p in sorted(self.problems.values(), key=lambda x: (x["level"] != "error", x["since"])):
            item = {k: (i18n.tr(v) if isinstance(v, str) and k in ("title", "detail", "where", "fix") else v)
                    for k, v in p.items()}
            if isinstance(item.get("action"), dict):
                item["action"] = dict(item["action"], label=i18n.tr(item["action"]["label"]))
            out.append(item)
        return out

    def problem_report(self) -> str:
        """Отчёт для нейросети или разработчика: что сломалось, окружение, журнал. Без ссылок и ключей."""
        import platform
        lines = [f"Enigma {APP_VERSION} — отчёт о проблемах", f"Время: {time.strftime('%Y-%m-%d %H:%M:%S')}",
                 f"Система: {platform.system()} {platform.release()} ({platform.machine()}), Python {platform.python_version()}",
                 f"Xray: {self.xray_ver or 'нет'}; совместимое ядро: {'есть' if self.paths.legacy_exists() else 'нет'}",
                 f"Подключено: {self.connected}; сервер: {self.current.name if self.current else '-'}; "
                 f"режим: {self.settings.get('mode')}; списки runetfreedom: {self.geo_in_use}",
                 f"Подписок: {len(self.settings['subscriptions'])}; серверов: {len(self.servers)}; "
                 f"рабочих: {sum(1 for s in self.servers if (s.result or {}).get('ok'))}", "", "Проблемы:"]
        if not self.problems:
            lines.append("- нет")
        for p in self.problems.values():
            code = f"{p['code']} " if p.get("code") else ""
            lines.append(f"- [{p['level']}] {code}{p['title']} (раз: {p['count']}, где: {p['where'] or '-'})")
            if p["detail"]:
                lines.append(f"  подробности: {p['detail']}")
            if p["fix"]:
                lines.append(f"  что делать: {p['fix']}")
        lines += ["", "Последние строки журнала:"] + list(self.logs)[-60:]
        text = "\n".join(lines)
        for meta in self.settings["subscriptions"]:  # ссылки на подписки — секрет
            text = text.replace(meta["url"], "<ссылка на подписку>")
        return text

    def _connecting(self) -> bool:
        """Идёт подключение или переподключение (ядро и движок TUN в этот момент перезапускаются — это не падение)."""
        if self.conn_busy():
            return True
        if self._conn_lock.acquire(blocking=False):
            self._conn_lock.release()
            return False
        return True

    @staticmethod
    def _death_note(proc) -> str:
        try:
            return proc.death_note() if hasattr(proc, "death_note") else "\n".join(list(proc.lines)[-3:])
        except Exception as exc:  # причина падения — для журнала; сама её добыча не должна ронять монитор
            return f"без подробностей ({exc})"

    def _xray_line(self, line: str) -> None:
        low = line.lower()
        if low.startswith(("panic:", "fatal error:")):
            self.log("Xray: " + line[:300])  # паника ядра — без «[Error]» в строке, раньше в журнал не попадала
            return
        if "[warning]" in low or "[error]" in low or "failed" in low:
            self.log("Xray: " + line[line.find("["):] if "[" in line else "Xray: " + line)

    def is_busy(self) -> bool:
        """Идёт хоть какая-то задача (фоновая или с подключением)."""
        return self._busy.locked() or self._conn_busy.locked()

    def bg_busy(self) -> bool:
        return self._busy.locked()

    def conn_busy(self) -> bool:
        return self._conn_busy.locked()

    def _in_conn_lane(self) -> bool:
        return getattr(self._lane, "name", "") == "conn"

    PREEMPT_WAIT = 20.0  # с: столько задача человека ждёт, пока остановится фоновая автоматика

    def run_task(self, title: str, func, *args, lane: str = "bg", user: bool = False) -> bool:
        """Запускает операцию в фоне. lane="conn" — действия с VPN (подключение, смена сервера, применение
        настроек): они идут параллельно с долгими задачами (lane="bg"). В каждой очереди — одна задача за раз.
        user=True — задачу начал человек (кнопкой), а не автоматика: так и пишется в журнале подключения.
        1.35: очередь занята автоматикой (автообновление, фоновый подбор…), а нажал человек — автоматика
        останавливается, и задача человека начинается следом, без «Подожди»."""
        conn = lane == "conn"
        lock = self._conn_busy if conn else self._busy
        stop = self.conn_stop if conn else self.stop_event
        if not lock.acquire(blocking=False):
            running_user = self._conn_user if conn else self._bg_user
            if not user or running_user:
                self.notify("error", text=f"Подожди: сейчас выполняется «{self.conn_text if conn else self.busy_text}».")
                return False
            self.log(f"Останавливаю «{self.conn_title if conn else self.busy_title}» (автоматика), чтобы выполнить «{title}».")
            stop.set()
            threading.Thread(target=self._task_after_preempt, args=(lock, title, func, args, conn, user),
                             daemon=True).start()
            return True
        threading.Thread(target=self._task_worker, args=(lock, title, func, args, conn, user), daemon=True).start()
        return True

    def _task_after_preempt(self, lock, title, func, args, conn, user) -> None:
        if lock.acquire(timeout=self.PREEMPT_WAIT):
            self._task_worker(lock, title, func, args, conn, user)
            return
        self.log(f"Автоматика не остановилась за {int(self.PREEMPT_WAIT)} с — «{title}» не начато. "
                 "Если так повторяется, нажми «Выгрузить процессы» в «Ещё».")
        self.notify("error", text=f"Подожди: сейчас выполняется «{self.conn_text if conn else self.busy_text}».")

    def _task_worker(self, lock, title, func, args, conn, user) -> None:
        """Тело фоновой задачи; lock уже взят и здесь отпускается."""
        self._lane.name = "conn" if conn else "bg"
        self._lane.task, self._lane.user, self._lane.why = title, user, ""
        if user and conn:
            self.note_user_conn()  # человек сам что-то делает с VPN — автоматика минуту молчит
        if conn:
            self.conn_text = self.conn_title = title
            self._conn_user = user
            self.conn_stop.clear()
            self.notify("conn", active=True, text=title)
        else:
            self.busy_text = self.busy_title = title
            self._bg_user = user
            self.stop_event.clear()
            self.notify("busy", active=True, text=title)
        try:
            func(*args)
        except Busy:
            pass
        except Cancelled:
            self.log("Остановлено.")
            self.notify("info", text="Остановлено.")
        except Exception as exc:  # показываем человеку понятную ошибку
            if errorlog.is_bug(exc):
                self.errors.record_exc(exc, f"задача: {title}")
            self.log(f"Ошибка: {exc}")
            self.notify("error", text=str(exc))
            self.problem("task:" + title, f"Не получилось: {title}", str(exc), where=title,
                         fix="Повтори действие. Если ошибка повторяется — скопируй отчёт и пришли его.")
        else:
            self.resolve("task:" + title)
        finally:
            # 1.35.1: «Стоп» этой задачи не должен остаться взведённым после неё. Раньше оставался до следующей
            # задачи — и проверки монитора и автопилота (они берут тот же флаг) сразу «останавливались»:
            # «Данные: не идут», сервер помечался «нет данных».
            if conn:
                self.conn_stop.clear()
                self.conn_text = self.conn_title = ""
                self._conn_user = False
                lock.release()
                self.notify("conn", active=False, text="")
            else:
                self.stop_event.clear()
                self.busy_text = self.busy_title = ""
                self._bg_user = False
                lock.release()
                self.notify("busy", active=False, text="")
            self.save()

    def task_stop(self) -> threading.Event:
        """Флаг «Стоп» той задачи, в которой идёт вызов; вне задач (монитор, автопилот) — никогда не взведён."""
        lane = getattr(self._lane, "name", "")
        if lane == "conn":
            return self.conn_stop
        if lane == "bg":
            return self.stop_event
        return threading.Event()

    def check_stop(self) -> None:
        if (self.conn_stop if self._in_conn_lane() else self.stop_event).is_set():
            raise Cancelled()

    def progress(self, text: str) -> None:
        if self._in_conn_lane():
            self.conn_text = text
            self.notify("conn", active=True, text=text)
            return
        self.busy_text = text
        self.notify("busy", active=True, text=text)

    STOP_GRACE = 15.0  # с: задача не остановилась за это время — подсказка про «Выгрузить процессы»

    def stop_current(self) -> None:
        """Кнопка «Остановить»: всё, что сейчас выполняется, — и долгая задача, и подключение.
        (До 1.35 останавливалась только долгая задача, а подключение шло дальше — «Стоп не работает».)"""
        watch = []
        if self.bg_busy():
            self.stop_event.set()
            watch.append(("bg", self.busy_title))
            self.busy_text = "Останавливаю"
            self.notify("busy", active=True, text=self.busy_text)
        if self.conn_busy():
            self.conn_stop.set()
            watch.append(("conn", self.conn_title))
            self.conn_text = "Останавливаю"
            self.notify("conn", active=True, text=self.conn_text)
        if watch:
            threading.Thread(target=self._stop_watch, args=(watch,), daemon=True).start()

    def _stop_watch(self, watch: list) -> None:
        time.sleep(self.STOP_GRACE)
        stuck = [title for lane, title in watch
                 if title and (self.conn_title if lane == "conn" else self.busy_title) == title
                 and (self.conn_busy() if lane == "conn" else self.bg_busy())]
        if stuck:
            text = (f"«{stuck[0]}» не останавливается. Подожди ещё немного или нажми «Ещё» → «Выгрузить процессы» — "
                    "это остановит всё сразу.")
            self.log(text)
            self.notify("error", text=text)

    def save(self) -> None:
        self.settings["results"] = {s.key: s.result for s in self.servers if s.result}
        try:
            self.settings.save()
        except PermissionError:
            self.log("Не удалось сохранить настройки: файл занят другой программой (часто антивирус) — "
                     "сохраню при следующем изменении")
        except OSError as exc:
            self.log(f"Не удалось сохранить настройки: {exc}")

    # ---------- запуск и завершение ----------

    def startup(self) -> None:
        self.safe_start_begin()  # прошлые запуски падали — этот без необязательной автоматики (protect.py)
        if self.safe_mode:
            self.settings.overlay = {k: False for k in protect.SAFE_OFF}
        self.livecheck_cleanup()
        self._update_failed_note()
        self._reports_move()
        if xray.kill_stale(self.paths):
            self.log("Остановлен Xray, оставшийся от прошлого запуска.")
        self._install_pending_core()
        backup = self.settings.get("proxy_backup")
        port = self.settings.get("proxy_backup_port") or self.settings["http_port"]
        if sysproxy.is_ours(port):
            sysproxy.restore(backup)
            self.log("Восстановлены системные настройки прокси после прошлого аварийного закрытия.")
        self.settings["proxy_backup"] = None
        self.settings["proxy_backup_port"] = None
        self.load_cached()
        try:
            self._sched_refresh()  # 1.38: ссылки расписания на сегодня
            self._sched_problems()
        except Exception as exc:  # noqa: BLE001
            self.log(f"Расписание: {exc}")
        self._ads_removed()
        self._routing_migrate()
        self._admin_task_migrate()
        self.awg_restore()
        if os.path.isfile(self._dns_state_path):
            threading.Thread(target=self.dns_startup, daemon=True).start()  # DNS компьютера после 1.30 — как было
        self._monitor.start()
        self._check_files()
        if not self.paths.xray_exists():
            self.log("Ядро Xray ещё не скачано — его скачает «Автонастройка» или кнопка «Обновить ядро».")
        last = None
        if self.settings.get("auto_connect_on_start") and self.servers:
            if self.settings.get("engine_pick") == "awg":
                last = None if self.awg_active else self.toggle_target()
            else:
                last = self.find(self.settings.get("last_server_key", ""))
        dpi_ready = self.dpi_supported and (
            (self.settings.get("zapret_enabled") and self.settings.get("zapret_strategy") and self.dpi_paths.zapret_installed())
            or (self.settings.get("byedpi_role") != "off" and self.settings.get("byedpi_strategy")
                and self.dpi_paths.byedpi_installed()))
        if dpi_ready or last:
            self.run_task("Подключение" if last else "Включаю обход замедлений", self._startup_task, last, bool(dpi_ready))

    def _startup_task(self, last, dpi_ready: bool) -> None:
        """При запуске: сначала обход замедлений (чтобы ядро сразу знало, куда вести YouTube), потом VPN."""
        if dpi_ready:
            self.progress("Включаю обход замедлений")
            self._apply_network_strategies()
            self._dpi_starting = True  # 1.36.3: при запуске недавно проверенные обманки WARP — без перебора
            try:
                self.start_dpi(verify=True)
            except Exception as exc:
                self.log(f"Обход замедлений не включился: {exc}")
            finally:
                self._dpi_starting = False
        if last:
            self.connect_start(last)

    def load_cached(self) -> None:
        """Загружает сохранённые подписки без сети и без побочных действий (так же это делает проверка программы)."""
        xray.WIPE_CONFIGS = secure.IS_WINDOWS and bool(self.settings.get("encrypt_data", True))
        if self.settings.secure_failed:
            self.problem("secure", "Подписки и пароли не расшифровались",
                         "Похоже, папку программы перенесли на другой компьютер или в другую учётную запись Windows.",
                         where="Главная → подписки",
                         fix="Добавь подписку снова. Чтобы переносить настройки, пользуйся «Поделиться → файл настроек».")
        self._migrate_old_subscription()
        os.makedirs(self._subs_dir(), exist_ok=True)
        for meta in self.settings["subscriptions"]:
            cache = self._sub_cache(meta["id"])
            if os.path.isfile(cache):
                try:
                    with open(cache, encoding="utf-8") as f:
                        self.sub_objs[meta["id"]] = subscription.parse_body(secure.decode(f.read()))
                except (OSError, secure.SecureError):
                    pass
        self._rebuild_servers()
        self.xray_ver = xray.xray_version(self.paths)

    def run_check(self) -> dict:
        """«Проверка программы» из интерфейса."""
        from . import diagnostics
        self.progress("Проверка программы")
        report = diagnostics.run(self, stop=self.stop_event, progress=lambda text: self.notify("busy", active=True, text=text))
        self.notify("check", report=report)
        self.log(f"Проверка программы: ошибок {report['errors']}, предупреждений {report['warnings']}.")
        return report

    def shutdown(self) -> None:
        self._closing = True
        self.stop_event.set()
        self.safe_start_end()
        try:
            self.disconnect(quiet=True)
            if self.awg_active:
                self.disconnect_awg(quiet=True)  # программа закрыта — AmneziaWG тоже выключается
        finally:
            try:
                self.byedpi.stop()
                self.zapret.shutdown()
                self.admin.shutdown()
                if self.hotspot.get("on"):
                    hotspot.run("stop")  # программа закрыта — раздача без VPN никому не нужна
            except Exception:
                pass
            self.save()

    def _set_servers(self, servers: list[Server]) -> None:
        seen: set = set()
        # один и тот же сервер второй раз (повтор в подписке) — лишний: иначе «подключён» горит у всех копий
        servers = [s for s in servers if not (s.key in seen or seen.add(s.key))]
        saved = dict(self.settings.get("results", {}) or {})
        saved.update({s.key: s.result for s in self.servers if s.result})
        for s in servers:
            if s.key in saved and isinstance(saved[s.key], dict):
                s.result = saved[s.key]
        self.servers = servers
        if self.current:
            same = self.find(self.current.key)
            if same:
                self.current = same
        self.notify("servers")

    def find(self, key: str) -> Server | None:
        return next((s for s in self.servers if s.key == key), None)

    def _need_xray(self) -> None:
        if not self.paths.xray_exists():
            self.progress("Скачиваю ядро Xray")
            self.update_xray()

    def ensure_legacy(self) -> None:
        """Совместимое ядро для серверов без шифрования (новые ядра их не пускают)."""
        if self.paths.legacy_exists():
            return
        self.progress("Скачиваю совместимое ядро Xray")
        version = self._fetch_any(lambda p: xray.download_legacy_xray(self.paths, proxy_port=p), "Совместимое ядро Xray")
        self.log(f"Скачано совместимое ядро Xray {version} для серверов без шифрования.")

    # ---------- подписки ----------

    def _subs_dir(self) -> str:
        return os.path.join(self.paths.data_dir, "subs")

    def _sub_cache(self, sid: str) -> str:
        return os.path.join(self._subs_dir(), f"{sid}.txt")

    def _sub_meta(self, sid: str) -> dict | None:
        return next((m for m in self.settings["subscriptions"] if m["id"] == sid), None)

    def _migrate_old_subscription(self) -> None:
        old = (self.settings.get("subscription_url") or "").strip()
        if old and not self.settings["subscriptions"]:
            sid = secrets.token_hex(3)
            self.settings["subscriptions"].append({"id": sid, "name": "", "url": old, "title": "", "usage": {},
                                                   "last_update": self.settings.get("last_sub_update", 0)})
            legacy = os.path.join(self.paths.data_dir, "subscription.txt")
            os.makedirs(self._subs_dir(), exist_ok=True)
            if os.path.isfile(legacy):
                os.replace(legacy, self._sub_cache(sid))
        self.settings["subscription_url"] = ""

    def _pins(self) -> dict:
        """Отпечатки сертификатов серверов «не проверять сертификат» — общие для движка и сборки настроек ядра."""
        pins = self.settings.setdefault("cert_pins", {})
        xray.CERT_PINS = pins
        return pins

    def _rebuild_servers(self) -> None:
        self._pins()
        servers: list[Server] = []
        for meta in self.settings["subscriptions"]:
            obj = self.sub_objs.get(meta["id"])
            if not obj:
                continue
            for s in obj.servers:
                s.sub_id = meta["id"]
                servers.append(s)
        for link in self.settings.get("manual_links", []):
            srv = parse_link(link)
            if srv:
                srv.sub_id = "manual"
                servers.append(srv)
        self._set_servers(servers)

    def sub_name(self, meta: dict) -> str:
        if meta.get("name"):
            return meta["name"]
        if meta.get("title"):
            return countries.split_flag(meta["title"])[1]
        return urlsplit(meta["url"]).hostname or "Подписка"

    def add_subscription(self, raw: str, name: str = "") -> None:
        raw = (raw or "").strip()
        if subscription.looks_like_server_link(raw):
            self.add_servers(raw)
            return
        url = subscription.normalize_url(raw)
        existing = next((m for m in self.settings["subscriptions"] if m["url"] == url), None)
        if existing:
            if name:
                existing["name"] = name
            self.update_subscription(existing["id"])
            return
        meta = {"id": secrets.token_hex(3), "name": name.strip(), "url": url, "title": "", "usage": {},
                "last_update": 0}
        self.progress("Загружаю подписку")
        self._fetch_into(meta)  # бросит понятную ошибку, если серверов нет — тогда подписку не добавляем
        self.settings["subscriptions"].append(meta)
        self._rebuild_servers()
        self.save()
        servers = [s for s in self.servers if s.sub_id == meta["id"]]
        try:
            self.test_all(servers)  # как в Happ: сразу показываем пинг (при первом запуске скачается ядро)
        except Exception as exc:
            self.log(f"Проверка пинга не удалась: {exc}")

    def _fetch_into(self, meta: dict) -> subscription.Subscription:
        proxy = self.ports.get("health") if self.connected else None
        try:
            sub = subscription.fetch(meta["url"], meta.get("user_agent") or self.settings.get("user_agent", ""),
                                     proxy_port=proxy, own_http_port=self.settings["http_port"],
                                     hwid=self.settings.get("hwid", ""), relay=self._sub_relay)
        except Exception as exc:
            self.sub_errors[meta["id"]] = str(exc)
            self.problem("sub:" + meta["id"], f"Подписка «{self.sub_name(meta)}» не обновляется", str(exc),
                         where="Главная → подписки", fix="Проверь интернет и ссылку. Подробности — на карточке подписки.")
            raise
        self.sub_errors.pop(meta["id"], None)
        self.resolve("sub:" + meta["id"])
        for w in sub.warnings:
            self.log(w)
        provider_notes = [w for w in sub.warnings if w.startswith("Провайдер:")]
        if provider_notes and not any(s.supported for s in sub.servers):
            self.sub_errors[meta["id"]] = "\n".join(provider_notes)
        os.makedirs(self._subs_dir(), exist_ok=True)
        with open(self._sub_cache(meta["id"]), "w", encoding="utf-8") as f:
            f.write(secure.encode(sub.raw) if self.settings.get("encrypt_data", True) else sub.raw)
        self.sub_objs[meta["id"]] = sub
        meta["notices"] = sub.notices
        meta["title"] = sub.title or meta.get("title", "")
        meta["usage"] = sub.usage()
        meta["last_update"] = time.time()
        if sub.user_agent and sub.user_agent != self.settings.get("user_agent"):
            meta["user_agent"] = sub.user_agent  # запоминаем, какой формат сработал
        self.settings["last_sub_update"] = time.time()
        supported = sum(1 for s in sub.servers if s.supported)
        real = sum(1 for s in sub.servers if not s.stub)
        if sub.notices and not supported:
            msg = f"«{self.sub_name(meta)}»: вместо серверов провайдер прислал сообщение: «{sub.notices[0]}»"
            self.log(msg)
            self.problem("stub:" + meta["id"], f"Провайдер не прислал серверы в «{self.sub_name(meta)}»",
                         sub.notices[0], where="Главная → подписки",
                         fix="Прочитай сообщение провайдера на карточке подписки и обнови её.")
            return sub
        self.resolve("stub:" + meta["id"])
        msg = f"«{self.sub_name(meta)}»: серверов {real}, поддерживается {supported}"
        if sub.route and sub.route != "напрямую":
            msg += f" (загружено {sub.route})"
        usage = sub.usage_text()
        self.log(msg + (f". {usage[0].upper() + usage[1:]}." if usage else "."))
        return sub

    RELAY_SERVERS = 3
    _relay_failed_at = 0.0

    def _relay_servers(self) -> list[Server]:
        """Серверы для скачивания подписки в обход блокировки: рабочие, кроме текущего; разные страны,
        и российский, если есть (сервер подписки может пускать только российские адреса)."""
        cur = self.current.key if self.connected and self.current else None
        pool = [s for s in tester.ranked(self.servers) if s.key != cur and not s.insecure and not s.stub
                and s.engine == "xray"]
        picked: list[Server] = []
        ru = next((s for s in pool if countries.detect(s.name)[0] == "RU"), None)
        if ru:
            picked.append(ru)
        seen = {countries.detect(s.name)[0] for s in picked}
        for s in pool:  # сначала разные страны
            if len(picked) >= self.RELAY_SERVERS:
                break
            cc = countries.detect(s.name)[0]
            if s not in picked and (not cc or cc not in seen):
                picked.append(s)
                seen.add(cc)
        for s in pool:
            if len(picked) >= self.RELAY_SERVERS:
                break
            if s not in picked:
                picked.append(s)
        return picked

    def _relay(self, attempt, why: str):
        """Через другие рабочие серверы на временном ядре: attempt(название, порт) → результат или None.
        Возвращает первый удачный результат или None."""
        cands = self._relay_servers()
        if not cands or not self.paths.xray_exists():
            return None
        self.progress(why)
        ports = netutil.find_free_ports(len(cands), avoid=tester.RESERVED_PORTS)
        proc = xray.XrayProcess(self.paths)
        cfg_path = os.path.join(self.paths.data_dir, "relay.json")
        try:
            proc.start(xray.build_test_config(cands, ports, None, self.xray_ver or ""), cfg_path, wait_for=ports)
        except Exception as exc:
            self.log(f"Временное ядро не запустилось: {exc}")
            return None
        try:
            for srv, port in zip(cands, ports):
                self.check_stop()
                got = attempt(f"через сервер «{srv.name}»", port)
                if got:
                    return got
        finally:
            proc.stop()
            xray.wipe(cfg_path)
        return None

    def _sub_relay(self, attempt):
        """Подписка не скачалась ни напрямую, ни через VPN: пробуем через другие серверы на временном ядре."""
        return self._relay(attempt, "Сервер подписки недоступен — пробую через другие серверы")

    def _fetch_any(self, job, what: str):
        """Скачивание своих файлов (списки, ядро, обновления) любым рабочим путём: через VPN (если подключено),
        напрямую (если DNS провайдера не знает адрес — через защищённый DNS), через другие серверы.
        job(proxy_port) возвращает результат или бросает исключение. Не вышло нигде — первая ошибка."""
        routes = [("через VPN", self.ports["health"])] if self.connected and self.ports.get("health") else []
        routes.append(("напрямую", None))
        errors: list[str] = []
        first: list[Exception] = []
        for name, port in routes:
            self.check_stop()
            try:
                return job(port)
            except (Cancelled, PermissionError):
                raise
            except Exception as exc:
                first.append(exc)
                errors.append(f"{name}: {netutil.human_error(exc)}")
        box: dict = {}

        def attempt(name, port):
            try:
                box["result"] = job(port)
                return True
            except (Cancelled, PermissionError):
                raise
            except Exception as exc:
                errors.append(f"{name}: {netutil.human_error(exc)}")
                return None
        # другие серверы не помогли только что — не запускаем временное ядро на каждый файл подряд
        if time.time() - self._relay_failed_at > 120:
            if self._relay(attempt, f"{what}: пробую через другие серверы"):
                self.log(f"{what}: скачано через другой сервер — напрямую не открывается.")
                return box.get("result")
            self._relay_failed_at = time.time()
        self.log(f"{what}: не скачалось ({'; '.join(dict.fromkeys(errors))}).")
        raise first[0]

    def update_subscription(self, sid: str | None = None) -> None:
        metas = [m for m in self.settings["subscriptions"] if sid is None or m["id"] == sid]
        if not metas:
            if sid is None:
                raise RuntimeError("Подписок пока нет — нажми «Добавить подписку».")
            raise RuntimeError("Подписка не найдена.")
        errors = []
        for meta in metas:
            self.check_stop()
            self.progress(f"Обновляю «{self.sub_name(meta)}»")
            try:
                self._fetch_into(meta)
            except Exception as exc:
                errors.append(f"«{self.sub_name(meta)}»: {exc}")
                self.log(f"Подписка «{self.sub_name(meta)}» не обновилась: {exc}")
        self._rebuild_servers()
        self.save()
        self._sub_alerts()
        if self.current and not self.find(self.current.key):
            self.log("Сервера, к которому ты подключён, больше нет в подписке — он работает до переключения.")
        if errors and len(errors) == len(metas):
            raise RuntimeError("\n".join(errors))

    def remove_subscription(self, sid: str) -> None:
        meta = self._sub_meta(sid)
        if not meta:
            return
        self.settings["subscriptions"] = [m for m in self.settings["subscriptions"] if m["id"] != sid]
        self.sub_objs.pop(sid, None)
        self.sub_errors.pop(sid, None)
        self.resolve("sub:" + sid, "stub:" + sid)
        try:
            os.remove(self._sub_cache(sid))
        except OSError:
            pass
        self._rebuild_servers()
        self.save()
        self.log(f"Подписка «{self.sub_name(meta)}» удалена.")

    def rename_subscription(self, sid: str, name: str) -> None:
        meta = self._sub_meta(sid)
        if meta:
            meta["name"] = name.strip()
            self.save()
            self.notify("servers")

    def add_servers(self, text: str) -> int:
        added, bad = 0, []
        saved = self.settings.setdefault("manual_links", [])
        try:
            lines = links.text_to_links(text)  # конфиг AmneziaWG целиком и ключи Amnezia vpn:// — тоже сюда
        except links.LinkError as exc:
            raise RuntimeError(f"Не получилось прочитать: {exc}.") from exc
        for line in lines:
            line = line.strip()
            if not line:
                continue
            srv = parse_link(line)
            if not srv:
                bad.append(line[:40])
                continue
            if line not in saved:
                saved.append(line)
                added += 1
            if not srv.supported:
                self.log(f"Сервер «{srv.name}» добавлен, но не поддерживается: {srv.note}")
        if not added and bad:
            raise RuntimeError("Не нашёл ссылок на серверы. Нужны ссылки вида vless://, vmess://, trojan://, ss://, "
                               "hysteria2://, tuic://, anytls://, ключ Amnezia vpn:// или конфиг AmneziaWG.")
        self._rebuild_servers()
        self.save()
        self.log(f"Добавлено своих серверов: {added}.")
        return added

    def remove_server(self, key: str) -> None:
        srv = self.find(key)
        if not srv or srv.sub_id != "manual":
            raise RuntimeError("Удалять можно только свои серверы. Серверы подписки обновляются вместе с ней.")
        if self.awg_active and self.awg_active.key == key:
            self.disconnect_awg()
        self.settings["manual_links"] = [x for x in self.settings.get("manual_links", []) if x.strip() != srv.link]
        self._rebuild_servers()
        self.save()

    # ---------- тесты ----------

    def _on_result(self, srv: Server) -> None:
        if srv.result and "ok" in srv.result and not srv.stub:
            ok = bool(srv.result.get("ok"))
            # при белых списках не работают все обычные серверы сразу — в историю сервера это не пишем
            if ok or not self.whitelist_mode:
                self._note_quality(srv.key, ok)
            srv.result["hour_penalty"] = self.hour_penalty(srv.key)
        self.notify("server", key=srv.key)

    # ---------- история качества серверов ----------
    # По каждому серверу — сколько раз он работал и не работал в каждый час суток. Сервер, который часто
    # не работает именно в это время (например, по вечерам), при выборе лучшего отодвигается назад.

    HIST_PENALTY = 1500  # «штраф» к оценке сервера при 100% неудач в этот час (оценка — примерно миллисекунды)

    def _note_quality(self, key: str, ok: bool, hour: int | None = None) -> None:
        hist = self.settings.setdefault("server_hist", {})
        h = time.localtime().tm_hour if hour is None else hour
        row = hist.setdefault(key, [[0, 0] for _ in range(24)])
        cell = row[h]
        cell[0 if ok else 1] += 1
        if cell[0] + cell[1] > 40:  # старое весит меньше нового
            cell[0], cell[1] = (cell[0] + 1) // 2, (cell[1] + 1) // 2
        if len(hist) > 600:
            known = {x.key for x in self.servers}
            for k in [k for k in hist if k not in known][:200]:
                hist.pop(k, None)

    def hour_penalty(self, key: str, hour: int | None = None) -> float:
        """Насколько сервер ненадёжен в этот час (и соседние): 0 — нормально, HIST_PENALTY — всегда отказывает."""
        row = (self.settings.get("server_hist") or {}).get(key)
        if not row:
            return 0.0
        h = time.localtime().tm_hour if hour is None else hour
        ok = sum(row[(h + d) % 24][0] for d in (-1, 0, 1))
        fail = sum(row[(h + d) % 24][1] for d in (-1, 0, 1))
        if ok + fail < 3:
            return 0.0
        rate = fail / (ok + fail)
        return self.HIST_PENALTY * rate if rate > 0.2 else 0.0

    def test_all(self, servers: list[Server] | None = None, early: bool = False) -> int:
        """Проверка серверов. early — автонастройка: первый ответивший сервер (из тех, что берёт «Авто») сразу
        включается своей очередью, не дожидаясь конца проверки, — чтобы интернет был, пока ищется лучший."""
        self._need_xray()
        servers = servers if servers is not None else self.servers
        if not servers:
            raise RuntimeError("Список серверов пуст — сначала обнови подписку.")
        servers = [x for x in servers if x.engine != "awg"]  # AmneziaWG проверяется только включением
        if not servers:
            self.log("Конфиги AmneziaWG проверяются включением: выбери его и нажми большую кнопку.")
            return 0
        if any(self._sched_host_of(x) for x in servers):
            self._sched_knock_all(force=True)  # 1.38: порты расписания открыты только после стука
            time.sleep(0.4)
        if certpin.fill(servers, self._pins(), refresh=True):  # сертификат сервера мог смениться — снимаем заново
            self.save()
        if singbox.bridged(servers) and not self._ensure_singbox():
            servers = [x for x in servers if x.engine != "singbox"]
            self.log("TUIC и AnyTLS сейчас не проверить: sing-box не скачался.")
            if not servers:
                return 0
        self.progress(f"Проверяю серверы ({sum(1 for s in servers if not s.stub)})")
        self._core_versions()
        self._pin_server_dns(servers)
        on_result = self._on_result
        if early:
            started = [False]
            n0 = self._user_conn_n

            def on_result(srv: Server) -> None:
                self._on_result(srv)
                if started[0] or not (srv.result or {}).get("ok") or srv.result.get("testing"):
                    return
                if self._user_conn_n > n0 or self.method() not in ("auto", "server") or self.conn_busy() \
                        or (self.connected and not self.live.get("weak")) or srv not in self.pool():
                    return
                started[0] = True
                self.log(f"Автонастройка: сразу включаю рабочий сервер «{srv.name}», дальше ищу лучший.")
                self.run_task("Включаю рабочий сервер", self.connect, srv, lane="conn")
        working = tester.test_servers(self.paths, servers, self.settings["ping_host"], self.settings["ping_path"],
                                      on_result, self.stop_event, self.log, ensure_core=self.ensure_legacy,
                                      mask_retry=bool(self.settings.get("mask_auto", True)),
                                      fp_retry=bool(self.settings.get("fp_auto", True)))
        self.notify("servers")
        self.check_stop()
        if self.whitelist_mode:
            for srv in servers:
                if (srv.result or {}).get("ok"):
                    srv.result["whitelist"] = True
                    self._on_result(srv)
        best = tester.ranked(self.servers, key=self._rank_key())
        msg = f"Проверка завершена: работает {working} из {len(servers)}."
        if best:
            r = best[0].result
            msg += f" Лучший: {best[0].name} (пинг {r['ping_ms']} мс)."
        self.log(msg)
        self.notify("servers")
        if working and self.settings.get("stall_check", True) and not self._closing:
            threading.Thread(target=self._stall_bg, daemon=True).start()  # «16 КБ» — в фоне, выбор сервера не ждёт
        self.proto_watch()
        return working

    # ---------- 1.36: смена диалекта своего протокола ----------

    PROTO_ROTATE_GAP = 24 * 3600   # сама программа меняет диалект сервера не чаще раза в сутки

    def _proto_blocked(self) -> list[dict]:
        """Свои серверы, у которых проверены все варианты своего протокола и ни один не работает, хотя другие
        серверы работают (значит, интернет есть, а протокол сервера в этой сети закрыли)."""
        if not self.settings.get("exp_proto"):
            return []
        others_ok = any((x.result or {}).get("ok") for x in self.servers if not dialect.is_vproto(x))
        if not others_ok:
            return []
        out = []
        for h in self.settings.get("vps_hosts") or []:
            if not h.get("proto"):
                continue
            mine = [x for x in self.servers if x.sub_id == "manual" and x.address == h.get("host") and dialect.is_vproto(x)]
            if mine and all(x.result for x in mine) and not any(x.result.get("ok") for x in mine):
                out.append(h)
        return out

    def proto_watch(self) -> None:
        """После проверки серверов: свой протокол сервера закрыли — «!» с кнопкой «Сменить диалект»; если включено
        «сам менять диалект» и на сервер можно войти по ключу (без окна с паролем) — новый диалект сразу, не чаще
        раза в сутки. Новый диалект отключает прежние ссылки на других устройствах — их нужно раздать заново."""
        blocked = self._proto_blocked()
        if not blocked:
            self.resolve("proto_blocked")
            return
        h = blocked[0]
        auto = self.settings.get("proto_auto_rotate") and h.get("key") \
            and time.time() - float(h.get("proto_rotated") or 0) > self.PROTO_ROTATE_GAP
        if auto and not self._closing:
            h["proto_rotated"] = time.time()
            self.save()
            self.log(f"Свой протокол сервера «{h.get('name', '')}» в этой сети закрыли — меняю диалект сам.")
            threading.Thread(target=lambda: self.run_task("Свой сервер: новый диалект", self.vps_proto, h["id"]),
                             daemon=True).start()
            return
        self.problem("proto_blocked", f"Свой протокол сервера «{h.get('name', '')}» в этой сети не работает",
                     "Все варианты своего протокола не отвечают, а другие серверы работают — похоже, его закрыли.",
                     where="Свои серверы", fix="Нажми «Сменить диалект»: сервер получит новый вид трафика и новые ключи. "
                     "Ссылки на телефоне и у друзей после этого нужно раздать заново.", action="proto_rotate")

    def proto_rotate(self) -> str:
        """Кнопка «Сменить диалект» в «!»: новый диалект первому серверу, у которого протокол закрыли."""
        blocked = self._proto_blocked()
        if not blocked:
            self.resolve("proto_blocked")
            raise RuntimeError("Свой протокол сейчас работает — менять диалект не нужно.")
        blocked[0]["proto_rotated"] = time.time()
        name = self.vps_proto(blocked[0]["id"])
        self.resolve("proto_blocked")
        return name

    DNS_RECHECK = 600.0

    @staticmethod
    def _bogus_ip(ip: str) -> bool:
        """Так DNS провайдера «прячет» заблокированный адрес: 0.0.0.0, 127.x, частные сети."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return a.is_unspecified or a.is_loopback or a.is_private or a.is_link_local or a.is_reserved

    def _pin_server_dns(self, servers: list[Server]) -> None:
        """Имя сервера, которое DNS провайдера не находит (или подменяет на заглушку), берём из защищённого DNS:
        ядро подключится по адресу, а имя останется в TLS. Без этого такой сервер просто «не отвечает»."""
        now = time.time()
        seen = self._dns_seen
        hosts = set()
        for srv in servers:
            h = srv.address
            if not h or srv.stub or is_private_host(h):
                continue
            try:
                ipaddress.ip_address(h)
                continue  # уже адрес
            except ValueError:
                pass
            if now - seen.get(h, (0.0, ""))[0] > self.DNS_RECHECK:
                hosts.add(h)

        def check(h: str) -> tuple[str, str]:
            try:
                ips = {i[4][0] for i in socket.getaddrinfo(h, None, socket.AF_INET, socket.SOCK_STREAM)}
                if ips and not all(self._bogus_ip(ip) for ip in ips):
                    return h, ""
            except (OSError, UnicodeError):
                pass
            got = [ip for ip in netutil.doh_resolve(h) if not self._bogus_ip(ip)]
            return h, got[0] if got else ""
        if hosts:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for h, ip in pool.map(check, sorted(hosts)):
                    seen[h] = (now, ip)
        fresh = 0
        for srv in servers:
            ip = seen.get(srv.address, (0.0, ""))[1] if srv.address else ""
            if ip and not srv.pinned_ip:
                fresh += 1
            srv.pinned_ip = ip
        if fresh:
            self.log(f"DNS провайдера не знает адрес серверов: {fresh}. Подключаюсь к ним по адресам из защищённого DNS.")

    def speed_top(self, count: int = 3) -> None:
        self._need_xray()
        top = tester.ranked(self.servers, key=tester.game_score)[:count]
        if not top:
            raise RuntimeError("Нет рабочих серверов — сначала нажми «Проверить все».")
        self.progress(f"Замеряю скорость {len(top)} лучших серверов")
        self._core_versions()
        tester.speed_test_servers(self.paths, top, self._on_result, stop_event=self.stop_event, log=self.log,
                                  ensure_core=self.ensure_legacy)
        self.notify("servers")
        self.check_stop()
        for s in top:
            sp = s.result.get("speed_mbps")
            self.log(f"Скорость {s.name}: {sp} Мбит/с" if sp else f"Скорость {s.name}: не удалось замерить")
        self.notify("servers")

    UPLOAD_PICK_COUNT = 12   # 1.40: было 5 — самый быстрый на выгрузку часто не среди лучших по пингу
    UPLOAD_FINAL_COUNT = 3

    def upload_pick(self) -> str:
        """«Самый быстрый на выгрузку»: замер отправки (от тебя в интернет) — для Telegram, видео и файлов — и
        подключение к самому быстрому. 1.40: два круга — короткий замер у 12 лучших серверов, потом полный у трёх
        самых быстрых из них (короткий замер неточен, а полный у всех шёл бы слишком долго). → имя сервера."""
        self._need_xray()
        top = [s for s in self.ranked_pool() if s.engine != "awg"][:self.UPLOAD_PICK_COUNT]
        if not top:
            raise RuntimeError("Нет рабочих серверов — сначала нажми «Проверить все».")
        self._core_versions()
        if len(top) > self.UPLOAD_FINAL_COUNT:
            self.progress(f"Замеряю выгрузку: быстрый круг, серверов — {len(top)}")
            tester.speed_test_servers(self.paths, top, self._on_result, seconds=2.5, stop_event=self.stop_event,
                                      log=self.log, ensure_core=self.ensure_legacy, upload=True)
            self.check_stop()
            quick = sorted(top, key=lambda s: (s.result or {}).get("up_mbps") or 0, reverse=True)
            finals = [s for s in quick if ((s.result or {}).get("up_mbps") or 0) > 0][:self.UPLOAD_FINAL_COUNT]
            if finals:
                top = finals
        self.progress(f"Замеряю выгрузку: точный круг, серверов — {len(top)}")
        tester.speed_test_servers(self.paths, top, self._on_result, seconds=6.0, stop_event=self.stop_event, log=self.log,
                                  ensure_core=self.ensure_legacy, upload=True)
        self.check_stop()
        for s in top:
            up = (s.result or {}).get("up_mbps")
            self.log(f"Выгрузка через «{s.name}»: {up} Мбит/с" if up else
                     f"Выгрузка через «{s.name}»: не удалось замерить ({(s.result or {}).get('up_error') or 'нет ответа'})")
        best = max(top, key=lambda s: (s.result or {}).get("up_mbps") or 0)
        up = (best.result or {}).get("up_mbps") or 0
        if up <= 0:
            self.notify("servers")
            raise RuntimeError("Ни через один сервер не удалось замерить выгрузку — проверь интернет.")
        self.settings["up_best"] = best.key
        self.settings["sort"] = "upload"
        self.save()
        self.notify("servers")
        if self.method() != "server":
            self.set_method("server")
        if not (self.connected and self.current and self.current.key == best.key):
            self.connect(best)
        self.log(f"Самый быстрый на выгрузку — «{best.name}» ({up} Мбит/с): подключился к нему. Telegram и отправка "
                 "файлов пойдут через него.")
        return best.name

    def speed_current(self) -> None:
        if not self.connected:
            raise RuntimeError("Сначала подключись.")
        self.progress("Замеряю скорость текущего подключения")
        r = netutil.speed_test(self.ports["health"], tester.SPEED_URLS, seconds=10)
        direct = netutil.speed_test(None, tester.SPEED_URLS, seconds=6)
        parts = [f"через VPN: {r['mbps']} Мбит/с" if r["ok"] else f"через VPN: ошибка ({r['error']})",
                 f"без VPN: {direct['mbps']} Мбит/с" if direct["ok"] else "без VPN: не удалось"]
        text = "Скорость — " + ", ".join(parts)
        if self.current and r["ok"]:
            self.current.result = dict(self.current.result or {}, speed_mbps=r["mbps"])
            self._on_result(self.current)
        self.log(text)
        self.notify("summary", text=text)

    def direct_ping(self) -> dict:
        r = netutil.http_ping(self.settings["ping_host"], self.settings["ping_path"], self._direct_http(), rounds=5)
        self.live["direct_ping"] = r["ping_ms"] if r["ok"] else None
        self.notify("live")
        return r

    def _core_versions(self) -> None:
        tester.CORE_VERSIONS.update({self.paths.xray: self.xray_ver or "", self.paths.legacy_xray: xray.LEGACY_VERSION})

    def _use_mask(self, server: Server) -> bool | int:
        """Маскировка для сервера: False, True (первый способ) или номер способа, который ему помог."""
        if not self.settings.get("mask_auto", True):
            return False
        return (server.result or {}).get("mask") or False

    def _version_for(self, exe: str) -> str:
        return xray.LEGACY_VERSION if os.path.normcase(exe) == os.path.normcase(self.paths.legacy_xray) \
            else (self.xray_ver or "")

    def _rank_key(self):
        """Как выбирать лучший сервер: по скорости и пингу или, в режиме для игр, по пингу и его ровности.
        Плюс история: сервер, который часто не работает в это время суток, отодвигается назад."""
        base = tester.game_score if self.settings.get("game_mode") else tester.score

        def key(r):
            v = base(r)
            if v is None:
                return None
            bad_sites = float((r or {}).get("site_fail_until") or 0) > time.time()  # «Не работает» нашёл сервер лучше
            return v + float((r or {}).get("hour_penalty", 0)) + (ladder.CUT_PENALTY if (r or {}).get("cut") else 0.0) \
                + (ladder.CUT_PENALTY if bad_sites else 0.0)
        return key

    def backup_server(self) -> Server | None:
        """Сервер, на который Автопереход перейдёт первым."""
        cur = self.current.key if (self.current and self.connected) else ""
        for srv in self.ranked_pool():
            if srv.key != cur:
                return srv
        return None

    def _backup_info(self) -> dict | None:
        srv = self.backup_server()
        if not srv:
            return None
        cc, clean = countries.detect(srv.name)
        return {"name": clean, "cc": cc, "ping": (srv.result or {}).get("ping_ms")}

    def best(self, for_games: bool = False) -> Server | None:
        lst = tester.ranked(self.pool(), key=tester.game_score) if for_games else self.ranked_pool()
        return lst[0] if lst else None

    def ranked_pool(self, pool: list[Server] | None = None) -> list[Server]:
        """Рабочие серверы выбранного движка по оценке; при «Белых списках» — сначала серверы для них."""
        lst = tester.ranked(self.pool() if pool is None else pool, key=self._rank_key())
        if self.wl_first():
            lst.sort(key=lambda x: not self.is_wl_server(x))  # сортировка устойчивая: внутри групп — по оценке
        return lst

    ENGINE_PICKS = ("auto", "xray", "hy2", "singbox", "awg")

    def pool(self) -> list[Server]:
        """Серверы выбранного движка («Движок» на главной): Авто — все, кроме AmneziaWG (его включают отдельно).
        Выбрана подписка у «Автонастройки» (auto_scope) — только её серверы, пока среди них есть рабочие."""
        pick = self.settings.get("engine_pick", "auto")
        if pick not in self.ENGINE_PICKS or pick == "auto":
            lst = [s for s in self.servers if s.engine != "awg" and self._exp_ok(s)]
        else:
            lst = [s for s in self.servers if links.kind_of(s) == pick and self._exp_ok(s)]
        scope = self.auto_scope()
        if scope:
            mine = [s for s in lst if s.sub_id == scope]
            if any((s.result or {}).get("ok") or not s.result for s in mine if s.supported and not s.stub):
                return mine  # ещё не проверенные тоже держим в подписке: проверка решит
        return lst

    def auto_scope(self) -> str:
        """Подписка, внутри которой ищет «Автонастройка» и меняет серверы «Авто» ('' — все). Удалённая — не в счёт."""
        scope = str(self.settings.get("auto_scope") or "")
        if not scope:
            return ""
        return scope if any(s.sub_id == scope for s in self.servers) else ""

    def set_auto_scope(self, scope: str) -> None:
        scope = str(scope or "")
        if scope and not any(s.sub_id == scope for s in self.servers):
            raise RuntimeError("Такой подписки нет — обнови список.")
        self.settings["auto_scope"] = scope
        self.save()
        name = self._sub_name(scope) if scope else ""
        self.log(f"Автонастройка: ищет в подписке «{name}»." if scope else "Автонастройка: ищет во всех подписках.")
        self.notify("status")

    def _sub_name(self, sub_id: str) -> str:
        if sub_id == "manual":
            return "Мои серверы"
        for sub in self.settings.get("subscriptions") or []:
            if isinstance(sub, dict) and sub.get("id") == sub_id:
                return self.sub_name(sub)
        return sub_id

    def _exp_ok(self, s: Server) -> bool:
        """Эксперименты (DNS-туннель, свой протокол) попадают в «Авто», только когда включены."""
        if links.is_xdns(s):
            return bool(self.settings.get("exp_xdns"))
        if links.is_xicmp(s):
            return False  # ICMP-туннель — запасной путь: только выбором руками
        if dialect.is_vproto(s):
            # 1.39.3: свой протокол со своего сервера (подписка-ключ Enigma с закреплённым сертификатом) поставил сам
            # владелец — в «Авто» он нужен и без включённого эксперимента
            return bool(self.settings.get("exp_proto")) or self._own_server_sub(s)
        return True

    def _own_server_sub(self, s: Server) -> bool:
        if not s.sub_id or s.sub_id == "manual":
            return False
        meta = next((m for m in self.settings.get("subscriptions") or [] if m.get("id") == s.sub_id), None)
        return bool(meta and "#pin=" in str(meta.get("url", "")))

    ENGINE_NAMES = {"auto": "Авто", "xray": "Xray", "hy2": "Hysteria2", "singbox": "sing-box", "awg": "AmneziaWG"}

    def engine_state(self) -> dict:
        """«Движок» на главной: что выбрано и сколько серверов у каждого движка."""
        counts = {k: 0 for k in self.ENGINE_PICKS}
        for x in self.servers:
            if x.stub or not x.supported:
                continue
            counts[links.kind_of(x)] = counts.get(links.kind_of(x), 0) + 1
            if x.engine != "awg":
                counts["auto"] += 1
        return {"pick": self.settings.get("engine_pick", "auto"), "counts": counts,
                "singbox": os.path.isfile(self.tun_paths.singbox)}

    def toggle_target(self) -> Server | None:
        """Куда подключаться по большой кнопке: лучший сервер выбранного движка (для AmneziaWG — прошлый конфиг)."""
        pool = self.pool()
        if self.settings.get("engine_pick") == "awg":
            last = self.find(self.settings.get("last_awg_key") or "")
            return last if last in pool else (pool[0] if pool else None)
        best = self.best()
        if best:
            return best
        last = self.find(self.settings.get("last_server_key") or "")
        if last and last in pool and last.supported:
            return last
        return next((x for x in pool if x.supported and not x.stub), None)

    # ---------- способ на главном экране: Авто / VPN-сервер / AmneziaWG / Без VPN ----------

    METHODS = {"auto": "Авто", "server": "VPN-сервер", "awg": "AmneziaWG", "off": "Без VPN"}

    def method(self) -> str:
        """Выбранный способ. Старые настройки без него: AmneziaWG — если выбран этот движок,
        иначе «Авто» при включённом автопереходе и «VPN-сервер» без него."""
        m = self.settings.get("conn_method")
        if m in self.METHODS:
            return m
        if self.settings.get("engine_pick") == "awg":
            return "awg"
        return "auto" if self.settings.get("autopilot", True) else "server"

    def set_method(self, method: str) -> None:
        """Сменить способ. «Авто» — сервер выбирает и при сбое меняет программа; «VPN-сервер» — только
        выбранный тобой, без автосмены; «AmneziaWG» — свой конфиг через клиент AmneziaWG;
        «Без VPN» — VPN выключен, работает только ускорение YouTube и Discord."""
        if method not in self.METHODS:
            raise RuntimeError("Нет такого способа.")
        s = self.settings
        s["conn_method"] = method
        if method in ("auto", "server"):
            s["autopilot"] = method == "auto"
            if s.get("engine_pick") == "awg":
                s["engine_pick"] = "auto"
        elif method == "awg":
            s["engine_pick"] = "awg"
        self.save()
        self.log(f"Способ: {self.METHODS[method]}.")
        if method != "off" and self.accel_core:
            self._accel_core_sync()  # ушли из «Без VPN» — ядро без сервера больше не нужно
        self.notify("status")

    def method_off(self) -> None:
        """«Без VPN»: VPN выключается, ускорение YouTube и Discord включается (если ещё не работает)."""
        if self.awg_active:
            self.disconnect_awg()
        if self.connected or self.kill_on:
            self.disconnect()
        self.accel_on()
        self._accel_core_sync()  # ByeDPI и WARP без VPN — через ядро без сервера
        self._after_path_change()  # был VPN — стал обход без VPN: ответы DNS, полученные через VPN, не годятся

    def accel_on(self) -> None:
        """Ускорение YouTube и Discord: главный способ (zapret, ByeDPI или WARP), при неудаче — остальные."""
        if not self.dpi_supported:
            raise RuntimeError("Ускорение YouTube и Discord работает только в Windows.")
        changed = False
        if self.dpi_main() == "off":
            self._set_dpi_main("zapret", bool(self.settings.get("dpi_fallback", True)))  # «выключено» → снова по умолчанию
            self.save()
            self.notify("dpi")
            changed = True
        if changed or not self.dpi_mode:
            self.setup_dpi()

    def accel_off(self) -> None:
        self.set_dpi({"dpi_main": "off"})
        self.stop_dpi()

    def set_engine_pick(self, pick: str) -> None:
        if pick not in self.ENGINE_PICKS:
            raise RuntimeError("Нет такого движка.")
        self.settings["engine_pick"] = pick
        self.save()
        self.log(f"Движок: {self.ENGINE_NAMES[pick]}.")
        self.notify("status")

    # ---------- подключение ----------

    def _journal(self, kind: str, server: Server | None, why: str = "") -> None:
        """Запись в журнал подключения: кто (ты или какая автоматика) и почему."""
        lane = self._lane
        who = "user" if getattr(lane, "user", False) else (getattr(lane, "task", "") or "программа")
        why = why or getattr(lane, "why", "")
        try:
            self.journal.add(kind, server.name if server else "", who, self._scrub_secrets(why) if why else "",
                             (server.engine or "xray") if server else "")
            self.notify("journal")
        except Exception:
            pass

    def _warp_builtin_for(self, server: Server) -> Server | None:
        """Свой бесплатный WARP, а программы AmneziaWG на компьютере нет (или это не Windows): включаем его во
        встроенном ядре Xray с подбором обманок, а не ошибкой «скачай AmneziaWG». None — обычный путь AmneziaWG."""
        if server.key != getattr(self.own_warp(), "key", None) or not self.paths.xray_exists():
            return None
        if self.awg.client or self.awg.refresh():
            return None
        if not warpauto.core_ok(self.xray_ver or ""):
            return None
        self.log("Программы AmneziaWG нет — включаю бесплатный WARP во встроенном ядре Xray.")
        return self.warp_pick() or self.warp_xray()

    def connect(self, server: Server) -> None:
        """Подключиться (или переключиться) к серверу — с записью в журнал подключения."""
        prev = self.awg_active or (self.current if self.connected else None)
        try:
            self._connect(server)
        except Cancelled:
            raise
        except Exception as exc:
            self._journal("fail", server, str(exc))
            raise
        self._journal("connect" if prev is None else "reconnect" if prev.key == server.key else "switch", server)

    def _connect(self, server: Server) -> None:
        if server.engine == "awg":
            wsrv = self._warp_builtin_for(server)
            if wsrv is None:
                self.connect_awg(server)
                return
            server = wsrv  # свой WARP без программы AmneziaWG — во встроенном ядре Xray
        self._need_xray()
        if not server.supported:
            raise RuntimeError(f"«{server.name}» — {server.note}.")
        if self.awg_active:
            self.disconnect_awg(quiet=True)  # два VPN сразу не нужны: AmneziaWG выключается
        if certpin.target(server) and certpin.fill([server], self._pins()):
            self.save()
        if server.engine == "singbox" and not self._ensure_singbox():
            raise RuntimeError("Для TUIC и AnyTLS нужен sing-box, а он не скачался. Проверь интернет или выбери другой сервер.")
        if server.insecure:
            self.ensure_legacy()
        self._pin_server_dns([server])
        exe = self.paths.exe_for(server)
        self._vpn_wanted = True  # настройки ядра собираются для VPN (Discord — через него)
        with self._conn_lock:
            self.progress(f"Подключаюсь к {server.name}")
            s = self.settings
            try:
                self._bring_up(server, exe)
            except XrayError as last_exc:
                self.connected = False
                self._vpn_wanted = False
                self.notify("status")
                self.problem("connect", "Не удалось подключиться", str(last_exc), where=server.name,
                             fix="Выбери другой сервер или нажми «Автонастройка».", level="error")
                raise RuntimeError(f"Не удалось подключиться: {last_exc}") from last_exc
            self.kill_on = False
            self.accel_core = False
            self.connected = True
            self.current = server
            self._tun_up_at = time.time() if self.tun_active else 0.0
            self.resolve("connect", "core_crash", "no_working", "server_down", "port_busy", "kill_switch")
            self._ping_failures = 0
            self.live["weak"] = False
            self._slow_count = 0
            self._stats_prev = None
            self._health_at = self._mono()  # только что подключились и проверили — следующая проверка через 20 с
            self._silent_since = 0.0
            self._way_saved = ""
            if server.key != warpauto.WARP_KEY:
                s["last_server_key"] = server.key
            self.save()
        if self.dpi_mode == "zapret":
            threading.Thread(target=self._zapret_exclude_update, daemon=True).start()
        mode = routing.MODES.get(s.get("mode"), "")
        geo_note = "" if self.geo_in_use else " (без списков runetfreedom — работает встроенный список)"
        self.log(f"Подключено: {server.name}. Режим: {mode}{geo_note}.")
        if self.tun_active:
            self.log(f"Режим TUN: {tun.ENGINE_NAMES[self.tun_active]} — через программу идёт весь трафик компьютера.")
        self.notify("status")
        threading.Thread(target=self._after_connect, daemon=True).start()

    def _bring_up(self, server: Server, exe: str) -> None:
        """Запуск ядра (и TUN) с этим сервером, системный прокси. Общее для VPN и kill switch."""
        s = self.settings
        running = self.core_running  # порты уже наши
        self.ensure_lan_credentials()
        names = ("socks_port", "http_port") + (("lan_socks_port", "lan_http_port") if s.get("allow_lan") else ())
        for name in names:
            if not running and not netutil.is_port_free(int(s[name])):
                self.problem("port_busy", f"Порт {s[name]} занят другой программой", where="Настройки → порты",
                             fix="Закрой Happ, v2rayN и другие VPN-клиенты или поменяй порт в настройках.",
                             level="error")
                raise RuntimeError(f"Порт {s[name]} занят другой программой (возможно, Happ или v2rayN). "
                                   f"Закрой её или поменяй порт в настройках.")
        if not self.ports.get("health") or not running:
            extra = netutil.find_free_ports(5, start=21900, avoid=tester.RESERVED_PORTS)
            self.ports = {"socks": int(s["socks_port"]), "http": int(s["http_port"]),
                          "health": extra[0], "api": extra[1], "direct": extra[2], "direct_http": extra[3],
                          "metrics": extra[4]}
            self._metrics_fail = 0
            self._metrics_empty, self._metrics_crossed = 0, False
        wait = [self.ports["socks"], self.ports["http"], self.ports["health"]]
        try:
            open(self.paths.access_log, "w").close()
        except OSError:
            pass
        self._log_pos = 0
        self._auto_live = {}  # автоправила теперь в самих настройках ядра
        if not running and not self.proc.alive() and not server.insecure:
            self._install_pending_core()
        self._start_core(server, exe, wait)
        # в режиме TUN весь трафик и так идёт через программу — системный прокси не нужен
        want_proxy = s.get("system_proxy") and not self.tun_active
        if want_proxy and not sysproxy.is_ours(self.ports["http"]):
            backup = sysproxy.enable(self.ports["http"])
            s["proxy_backup"] = backup
            s["proxy_backup_port"] = self.ports["http"]
        elif not want_proxy and s.get("proxy_backup_port"):
            sysproxy.restore(s.get("proxy_backup"))
            s["proxy_backup"] = None
            s["proxy_backup_port"] = None
        self._after_path_change()

    def _path_sig(self) -> tuple:
        """Чем идёт трафик: TUN (каким движком) или прокси, маршрут, DNS. Сменилось — старые ответы DNS не годятся."""
        s = self.settings
        return (self.connected, self.tun_active, s.get("mode"), bool(s.get("dns_encrypted")), bool(s.get("system_proxy")),
                bool(s.get("ru_direct", True)), getattr(self, "dpi_mode", ""), bool(self.awg_active))

    def _after_path_change(self) -> None:
        """1.29: после смены движка или настроек некоторые сайты переставали открываться — Windows и браузер помнили
        ответы DNS, полученные прежним путём (через TUN — свои, напрямую — подменённые провайдером). Чистим кэш DNS
        Windows сразу, как только путь трафика сменился."""
        sig = self._path_sig()
        prev, self._last_path_sig = getattr(self, "_last_path_sig", None), sig
        if prev is None or prev == sig:
            return
        if self.flush_dns():
            self.log("Путь трафика сменился — кэш DNS Windows очищен, сайты откроются заново.")

    def flush_dns(self) -> bool:
        """ipconfig /flushdns (права администратора не нужны). В самопроверке подменяется."""
        if not sys.platform == "win32":
            return False
        try:
            r = subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=10, creationflags=0x08000000)
            return r.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def _reports_move(self) -> None:
        """1.35.1: отчёты переехали из data/reports в папку «Отчёты» рядом с программой — перенести старые."""
        old = os.path.join(self.paths.data_dir, "reports")
        if not os.path.isdir(old) or os.path.normcase(os.path.abspath(self.paths.data_dir)) != \
                os.path.normcase(os.path.abspath(os.path.join(self.paths.app_dir, "data"))):
            return
        try:
            os.makedirs(self.paths.reports_dir, exist_ok=True)
            for name in os.listdir(old):
                src, dst = os.path.join(old, name), os.path.join(self.paths.reports_dir, name)
                if os.path.isfile(src) and not os.path.exists(dst):
                    os.replace(src, dst)
            os.rmdir(old)
        except OSError:
            pass

    def _update_failed_note(self) -> None:
        """Скачанное обновление не встало (файл занят и т. п.) — установщик оставил записку: сказать об этом."""
        path = os.path.join(self.paths.data_dir, "update-failed.txt")
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read(400).strip()
            os.remove(path)
        except OSError:
            return
        self.log(f"Обновление не установилось, осталась прежняя версия: {text}. Программа скачает его снова; "
                 "если повторится — поставь архив через «Обновить.bat».")

    def livecheck_cleanup(self) -> bool:
        """1.35: «Проверку всего» прервали (закрыли окно, выключили компьютер) — убрать, что от неё осталось:
        её процессы (по полному пути к нашим файлам), туннель AmneziaWG, копию папки data с подписками.
        Сама проверка работает на копии data — у неё этот шаг пропускается."""
        import shutil
        if os.path.normcase(os.path.abspath(self.paths.data_dir)) != \
                os.path.normcase(os.path.abspath(os.path.join(self.paths.app_dir, "data"))):
            return False
        if unload.livecheck_state(self.paths.app_dir) != "leftover":
            return False
        mark = unload.read_livecheck_mark(self.paths.app_dir) or {}
        killed = []
        if unload.IS_WINDOWS:
            try:
                killed += unload.kill_in_dir(self.paths.bin_dir, {os.getpid()})
            except Exception as exc:  # noqa: BLE001 — уборка не должна мешать запуску
                self.log(f"Уборка после «Проверки всего»: {exc}")
        if mark.get("awg") and self.awg.client and self.awg.running():
            try:
                self.admin.run("awg", ["/uninstalltunnelservice", amneziawg.TUNNEL])
                killed.append("AmneziaWG")
            except Exception as exc:  # noqa: BLE001
                self.log(f"Уборка после «Проверки всего»: AmneziaWG — {exc}")
        shutil.rmtree(unload.livecheck_dir(self.paths.app_dir), ignore_errors=True)
        self.log("Убрал то, что осталось от прерванной «Проверки всего»" + (f": {', '.join(sorted(set(killed)))}." if killed else "."))
        return True

    def own_exes(self) -> list[str]:
        """Файлы программ, которые запускает программа: по ним «Выгрузить процессы» ищет зависшие."""
        return [self.paths.xray, self.paths.legacy_xray, self.tun_paths.singbox, self.tun_paths.tun2proxy,
                self.dpi_paths.winws1, self.dpi_paths.winws2, self.dpi_paths.ciadpi]

    def unload_processes(self) -> str:
        """Кнопка «Выгрузить процессы»: выключить VPN, AmneziaWG и ускорение и закрыть всё, что от них осталось
        (только наши файлы, по полному пути). Системный прокси и DNS — как было. Настройки не меняются."""
        self.progress("Выгружаю процессы программы…")
        self._vpn_wanted = False
        for step in (lambda: self.disconnect(quiet=True), lambda: self.disconnect_awg(quiet=True) if self.awg_active else None,
                     self.stop_dpi, self.bridge.stop):
            try:
                step()
            except Exception as exc:  # выгружаем дальше, даже если что-то не остановилось само
                self.log(f"Выгрузка: {exc}")
        killed: list[str] = []
        stuck = unload.find_own(self.own_exes(), unload.list_processes(), {os.getpid()})
        for pid, path in stuck:
            if unload.kill(pid):
                killed.append(os.path.basename(path))
        left = unload.find_own(self.own_exes(), unload.list_processes(), {os.getpid()}) if stuck else []
        if left:  # с правами администратора (zapret, TUN) — через помощника
            try:
                r = self.admin.run("kill_own", [])
                killed += list(r.get("killed") or [])
            except Exception as exc:
                self.log(f"Выгрузка: помощник с правами не ответил ({exc}).")
        for port in {self.settings.get("proxy_backup_port"), self.settings.get("http_port")}:
            if port and sysproxy.is_ours(port):
                sysproxy.restore(self.settings.get("proxy_backup"))
                self.settings["proxy_backup"] = None
                self.settings["proxy_backup_port"] = None
        self.flush_dns()
        self.notify("status")
        names = ", ".join(sorted(set(killed)))
        text = f"Процессы выгружены: {names}." if killed else "Процессы выгружены: зависших не было, всё остановлено."
        self.log(text)
        return text

    # ---------- режим TUN ----------

    TUN_FAILS = 2          # столько падений движка TUN за TUN_FAIL_WINDOW — и он пропускается
    TUN_FAIL_WINDOW = 600  # с
    TUN_SKIP_FOR = 3600    # с: сколько не пробовать сломавшийся движок (потом — снова)

    def _tun_failed(self, engine: str, reason: str) -> None:
        """Движок TUN упал. Дважды за 10 минут — час его не пробуем: «Авто» берёт следующий движок, а если других
        нет (или движок выбран вручную) — программа работает через системный прокси и честно об этом пишет."""
        now = time.time()
        hist = [t for t in self._tun_fail_times.get(engine, []) if now - t < self.TUN_FAIL_WINDOW] + [now]
        self._tun_fail_times[engine] = hist
        if len(hist) >= self.TUN_FAILS:
            self._tun_skip[engine] = (now + self.TUN_SKIP_FOR, reason)
            self._tun_fail_times[engine] = []
            self.log(f"Режим TUN через {tun.ENGINE_NAMES[engine]} падает снова и снова ({reason}) — "
                     f"час его не использую.")

    def _tun_skipped(self, engine: str) -> str:
        """Причина, если движок сейчас пропускается, иначе ''."""
        until, reason = self._tun_skip.get(engine, (0.0, ""))
        return reason if until > time.time() else ""

    TUN_TRUST_AFTER = 180  # с: сервер перестал отвечать в первые 3 минуты TUN — виноват TUN, а не сервер

    def _tun_broken_check(self) -> bool:
        """Только что включили TUN, и сервер сразу «не отвечает» (проверка связи — мимо TUN, прямо в ядро):
        значит, TUN ломает собственные соединения ядра. Так было в 1.26.0 — без TUN тот же сервер работал.
        TUN откладывается на час, программа переподключается через системный прокси и пишет об этом."""
        if not (self.tun_active and self.current and self._ping_failures >= 2 and self._tun_up_at
                and time.time() - self._tun_up_at < self.TUN_TRUST_AFTER) or self.conn_busy() or self.data_flowing():
            return False
        engine = self.tun_active
        reason = f"через {tun.ENGINE_NAMES[engine]} сайты не открываются, без TUN сервер работает"
        for e in tun.ENGINES:
            self._tun_skip[e] = (time.time() + self.TUN_SKIP_FOR, reason)
        self._ping_failures = 0
        self._tun_up_at = 0.0
        self.log(f"Режим TUN: сервер не отвечает сразу после включения TUN ({tun.ENGINE_NAMES[engine]}) — "
                 "переподключаюсь через системный прокси.")
        self.run_task("Переподключение", self._tun_reconnect, self.current, lane="conn")
        return True

    def _tun_reconnect(self, server: Server) -> None:
        self._lane.why = "режим TUN остановился"
        self.connect(server)

    def _tun_engines(self, server: Server) -> list[str]:
        """Какие движки пробовать: выбранный или, в «Авто», по очереди (сначала тот, что уже заработал).
        Движки, которые только что падали раз за разом (_tun_failed), пропускаются."""
        choice = self.settings.get("tun_engine", "auto")
        if choice in tun.ENGINES:
            return [] if self._tun_skipped(choice) else [choice]
        ver = xray.LEGACY_VERSION if server.insecure else (self.xray_ver or "")
        order = [e for e in tun.ENGINES if e != "xray" or tun.xray_supports_tun(ver)]
        pref = self.settings.get("tun_engine_auto")
        if pref in order:
            order.remove(pref)
            order.insert(0, pref)
        return [e for e in order if not self._tun_skipped(e)]

    def _ensure_tun_engine(self, engine: str, exe: str, server: Server) -> None:
        proxy = self.ports.get("health") if self.connected and self.proc.alive() else None
        if engine == "xray":
            ver = xray.LEGACY_VERSION if server.insecure else (self.xray_ver or "")
            if not tun.xray_supports_tun(ver):
                raise tun.TunError("ядро Xray слишком старое для режима TUN — обнови ядро")
            self._fetch_any(lambda p: tun.ensure_wintun(self.tun_paths, os.path.dirname(exe), p), "Драйвер Wintun")
        elif engine == "singbox":
            if not os.path.isfile(self.tun_paths.singbox):
                self.progress("Скачиваю sing-box")
                ver = self._fetch_any(lambda p: tun.download_singbox(self.tun_paths, p), "sing-box")
                self.log(f"sing-box скачан: версия {ver or '?'}.")
        elif engine == "tun2proxy":
            if not os.path.isfile(self.tun_paths.tun2proxy):
                self.progress("Скачиваю tun2proxy")
                ver = self._fetch_any(lambda p: tun.download_tun2proxy(self.tun_paths, p), "tun2proxy")
                self.log(f"tun2proxy скачан: версия {ver or '?'}.")
            self._fetch_any(lambda p: tun.ensure_wintun(self.tun_paths, self.tun_paths.t2p_dir, p), "Драйвер Wintun")

    def _start_core(self, server: Server, exe: str, wait: list[int]) -> None:
        """Запуск ядра; в режиме TUN — ещё и движка TUN. Если TUN не включился ни одним движком,
        программа подключается как обычно (системный прокси) и показывает «!» с причиной."""
        s = self.settings
        if server.key not in self._fm_warned and xray.needs_new_core(server, self._version_for(exe)):
            self._fm_warned.add(server.key)
            self.log(f"Сервер «{server.name}» просит новую маскировку (fm или перебор портов), а ядро Xray старое — "
                     "пока без неё. Обнови ядро на странице «Обновления».")
        engines = self._tun_engines(server) if s.get("tun_enabled") and self.tun_supported else []
        if s.get("tun_enabled") and self.tun_supported and not engines:
            why = "; ".join(f"{tun.ENGINE_NAMES[e]}: {self._tun_skipped(e)}" for e in tun.ENGINES if self._tun_skipped(e))
            self.tun_error = why
            self.problem("tun", "Режим TUN сейчас не держится — работаю через системный прокси", why,
                         where="Подключение", fix="Браузеры и большинство программ идут через VPN. Через час программа "
                         "снова попробует TUN. Выбрать другой движок можно в списке «Подключение».")
        errors = []
        cleaned = False
        admin_refused = False
        for engine in engines:
            for attempt in (1, 2):
                try:
                    self._start_with(server, exe, wait, engine)
                    if s.get("tun_engine", "auto") == "auto":
                        s["tun_engine_auto"] = engine
                    self.tun_error = ""
                    self.resolve("tun")
                    return
                except Cancelled:
                    raise
                except (XrayError, RuntimeError, OSError) as exc:
                    text = str(exc) or exc.__class__.__name__
                    if attempt == 1 and not cleaned and tun.adapter_taken(text):
                        cleaned = True  # адаптер «VedomyjVPN» остался от прошлого раза — убрать и попробовать снова
                        if self._tun_adapter_cleanup():
                            continue
                    errors.append(f"{tun.ENGINE_NAMES[engine]}: {text}")
                    self.log(f"Режим TUN через {tun.ENGINE_NAMES[engine]} не включился: {text}")
                    admin_refused = isinstance(exc, elevated.AdminError)
                    break
            if admin_refused:
                break  # без прав администратора не заработает ни один движок
        if engines:
            self.tun_error = errors[-1] if errors else ""
            self.problem("tun", "Режим TUN не включился", "; ".join(errors), where="Подключение",
                         fix="Сейчас программа работает через системный прокси. Нажми «Да», когда Windows спросит "
                             "разрешение, или выбери другой движок в списке «Подключение».")
        self._start_with(server, exe, wait, None)

    def _tun_adapter_cleanup(self) -> bool:
        """1.35.1: «Cannot create a file when that file already exists» — в Windows остался адаптер «VedomyjVPN»
        от прошлого запуска (его держал упавший процесс или он сломался). Помощник с правами убирает его
        (и отключённые «призраки» Wintun), после этого TUN включается заново. True — что-то убрано."""
        self.log("Режим TUN: в Windows остался старый адаптер VedomyjVPN — убираю его и включаю TUN заново.")
        try:
            r = self.admin.run("tun_cleanup", [], timeout=90)
        except Exception as exc:  # noqa: BLE001
            self.log(f"Режим TUN: старый адаптер убрать не вышло ({exc}).")
            return False
        removed = list(r.get("removed") or []) if r.get("ok") else []
        if not removed:
            self.log(f"Режим TUN: старый адаптер убрать не вышло ({r.get('error') or 'не найден'}).")
            return False
        self.log(f"Режим TUN: убрано старых адаптеров — {len(removed)}.")
        time.sleep(1.5)
        return True

    def _start_with(self, server: Server, exe: str, wait: list[int], engine: str | None) -> None:
        s = self.settings
        sh = self._sched_host_of(server)
        if sh:  # 1.38: перед подключением к расписанию — постучать (порты открываются только после стука)
            if self._sched_knock_host(sh):
                time.sleep(0.4)
        tun_cfg = None
        if engine:
            if not self.tun_active:
                self._phys_ip = netutil.lan_ip()  # адрес основного адаптера — до того, как маршруты уйдут в TUN
            self._ensure_tun_engine(engine, exe, server)
            self.progress(f"Включаю TUN: {tun.ENGINE_NAMES[engine]}")
            # 1.39: режим совместимости (Twingate, Tailscale…) — без блокировки DNS чужим программам: их DNS-сервер
            # должен ходить наружу, иначе сайты встают (Telegram работает — он без DNS)
            tun_cfg = {"engine": engine, "ipv6": tun.ipv6_available(),
                       "leak": bool(s.get("leak_protection", True)) and not s.get("tun_compat"),
                       "bind": tun.default_interface() if engine == "tun2proxy" else ""}
        # 1.37: ICMP-туннелю в Windows нужны «сырые» сокеты — только у ядра с правами администратора (через помощника)
        admin_core = engine == "xray" or (os.name == "nt" and links.is_xicmp(server))
        new_proc = self.xray_admin if admin_core else self.xray_normal
        if new_proc is not self.proc:
            self.proc.stop()
        if engine not in ("singbox", "tun2proxy"):
            self.tun_proc.stop()
            self._tun_sig = None
        self.proc = new_proc
        self.tun_bind = tun_cfg["bind"] if tun_cfg else ""
        use_geo = self.paths.geo_ready()
        attempts = [(use_geo, True)] + ([(True, False), (False, False)] if use_geo else [])
        variants = [tun_cfg]
        if tun_cfg and tun_cfg["ipv6"]:
            variants.append(dict(tun_cfg, ipv6=False))  # если IPv6 в системе выключен, адаптер с ним не запустится
        last_exc: Exception | None = None
        skip = self._bridge_for(server, exe)

        def build(variant, geo, geo_ru_ip):
            """Настройки ядра из текущих настроек программы. 1.34: та же функция собирает их заново для «применить
            без переподключения» (_hot_apply) — поэтому всё читается здесь, а не заранее."""
            st = self.settings
            s_cfg = dict(st, mode=self.net_profile["mode"]) if self.net_profile.get("mode") else st
            bare = server is self.ACCEL  # без VPN: ни своих серверов, ни мультисервера — только обход
            if bare:
                s_cfg = dict(s_cfg, mode="smart")
            return xray.build_run_config(server, s_cfg, self.ports, self.paths.access_log, geo, geo_ru_ip,
                                         dpi=self._dpi_route(), tun=variant, mask=self._use_mask(server),
                                         core_version=self._version_for(exe),
                                         multi=[] if bare else [m for m in self._multi_routes(server, exe)
                                                                if m["server"].key not in skip],
                                         routes=[] if bare else [r for r in self._route_plan(server, exe)
                                                                 if not (r.get("server") and r["server"].key in skip)],
                                         failover=[] if bare else [f for f in self._failover_for(server, exe)
                                                                   if f["server"].key not in skip])

        for variant in variants:
            for geo, geo_ru_ip in attempts:
                retry_geo = False
                for _ in range(4):  # каждая неудача может выключить одну необязательную возможность ядра
                    cfg = build(variant, geo, geo_ru_ip)
                    try:
                        self.proc.start(cfg, self.paths.run_config, wait_for=wait, exe=exe)
                        self.geo_in_use = geo
                        self._proxy_tags = [o["tag"] for o in cfg["outbounds"]
                                            if o["tag"] == "proxy" or o["tag"].endswith("@proxy")]
                        self._failover_tag = next((o["tag"] for o in cfg["outbounds"] if o["tag"] == "bk1"), "")
                        self._run_cfg = cfg
                        self._cfg_maker = (server.key, exe, lambda v=variant, g=geo, r=geo_ru_ip: build(v, g, r))
                        self._run_keys = self._restart_keys()
                        last_exc = None
                        break
                    except XrayError as exc:
                        last_exc = exc
                        low = str(exc).lower()
                        if not self._apps_off and "process" in low and s.get("app_routes"):
                            # ядро не знает правил по процессам — запускаемся без маршрутов приложений
                            self._apps_off = True
                            self.log(f"Ядро не поддерживает маршруты приложений ({exc}). Обнови ядро — пока приложения идут как все.")
                            continue
                        if not self._failover_off and cfg.get("burstObservatory") \
                                and any(w in low for w in ("observatory", "balancer", "fallback")):
                            self._failover_off = True
                            self.log(f"Ядро не поддерживает мгновенное переключение ({exc}). Пока без запасного сервера внутри ядра.")
                            continue
                        retry_geo = "geo" in low or "not found" in low
                        if retry_geo:
                            self.log(f"Списки сайтов не подошли ядру ({exc}). Пробую без части правил.")
                        break
                if last_exc is None or not retry_geo:
                    break
            if not last_exc:
                tun_cfg = variant
                break
            if engine != "xray":
                break
        if last_exc:
            raise last_exc
        if engine in ("singbox", "tun2proxy"):
            sig = (engine, self.ports["socks"], tun_cfg["leak"], bool(s.get("dns_encrypted")), tun_cfg["ipv6"],
                   *self._tun_apps())
            if sig != self._tun_sig or not self.tun_proc.alive():
                try:
                    self.tun_proc.start(*sig)
                except Exception:
                    self._tun_sig = None
                    self.proc.stop()
                    raise
                self._tun_sig = sig
        was = self.tun_active
        self.tun_active = engine or ""
        if self.tun_active != was:
            self._rebind_byedpi()
            if self.tun_active and self.dpi_mode == "zapret":
                threading.Thread(target=self._zapret_iface_check, daemon=True).start()
            if self.hotspot.get("on"):  # раздача должна идти с того адаптера, через который сейчас интернет
                threading.Thread(target=self._hotspot_restart, daemon=True).start()

    def _bridge_for(self, server: Server, exe: str) -> set[str]:
        """Мост sing-box для серверов TUIC/AnyTLS этого подключения (основной, мультисервер, свои маршруты, запасной).
        Возвращает ключи серверов, которых в мосте нет: если мост не включился, они просто не используются."""
        extra = [m["server"] for m in self._multi_routes(server, exe)]
        extra += [r["server"] for r in self._route_plan(server, exe) if r.get("server")]
        extra += [f["server"] for f in self._failover_for(server, exe)]
        try:
            self.bridge.ensure([server] + extra)
            return set()
        except XrayError as exc:
            if getattr(server, "engine", "xray") == "singbox":
                raise XrayError(f"мост sing-box: {exc}") from exc
            skip = {x.key for x in singbox.bridged(extra)}
            self.log(f"Мост sing-box не включился ({exc}) — серверы TUIC и AnyTLS пока не используются в правилах.")
            self.bridge.ensure([server])  # остальным мост не нужен — остановится
            return skip

    def _ensure_singbox(self) -> bool:
        """sing-box для TUIC и AnyTLS: скачивается сам при первой нужде. False — скачать не вышло."""
        if os.path.isfile(self.tun_paths.singbox):
            return True
        self.progress("Скачиваю sing-box (нужен для TUIC и AnyTLS)")
        try:
            ver = self._fetch_any(lambda p: tun.download_singbox(self.tun_paths, p), "sing-box")
        except Cancelled:
            raise
        except Exception as exc:
            self.log(f"sing-box не скачался: {exc}")
            return False
        self.log(f"sing-box скачан: версия {ver or '?'}.")
        return os.path.isfile(self.tun_paths.singbox)

    def _rebind_byedpi(self) -> None:
        """Без отбора по программам (Xray TUN, tun2proxy) ByeDPI привязывается к основному адаптеру — иначе петля."""
        bind = self._phys_ip if self.tun_active in ("xray", "tun2proxy") else ""
        if bind == self.byedpi.bind_ip:
            return
        self.byedpi.bind_ip = bind
        if self.byedpi.alive():
            try:
                self.byedpi.start(self.byedpi.args, port=self.byedpi.port)
            except dpi.DpiError as exc:
                self.log(f"ByeDPI: {exc}")

    def _direct_socks(self) -> int | None:
        """Проверки «без VPN» в режиме TUN идут через служебный вход ядра — он всегда напрямую."""
        return self.ports.get("direct") if self.tun_active and self.connected else None

    def _direct_http(self) -> int | None:
        return self.ports.get("direct_http") if self.tun_active and self.connected else None

    def _failover_for(self, server: Server, exe: str) -> list[dict]:
        """Запасной сервер внутри ядра: если основной перестал отвечать, новые соединения сразу идут через него,
        без переподключения. Лучший рабочий сервер, кроме основного (по возможности — на другом адресе)."""
        if self._failover_off or not self.settings.get("failover", True):
            return []
        main_host = (server.endpoint or "").rsplit(":", 1)[0]
        cands = [x for x in tester.ranked(self.pool(), key=self._rank_key())
                 if x.key != server.key and x.supported and not x.stub and self.paths.exe_for(x) == exe
                 and (x.result or {}).get("ok")]
        cands.sort(key=lambda x: (x.endpoint or "").rsplit(":", 1)[0] == main_host)  # сначала другой адрес
        return [{"server": cands[0], "mask": self._use_mask(cands[0])}] if cands else []

    def _tun_apps(self) -> tuple[tuple, tuple]:
        """Для sing-box: приложения напрямую и без сети (остальные выборы делает ядро Xray)."""
        direct, block = [], []
        if self.settings.get("tun_compat"):  # 1.39: программы, которые держат свои сети и DNS, — мимо туннеля
            direct += sorted({n[:-4] for n in debugchain.DNS_TAKERS})
        for name, spec in sorted((self.settings.get("app_routes") or {}).items()):
            if spec.get("via") == "direct":
                direct += apps.rule_process(name)
            elif spec.get("via") == "block":
                block += apps.rule_process(name)
        return tuple(direct), tuple(block)

    def tun_state(self) -> dict:
        s = self.settings
        return {"enabled": bool(s.get("tun_enabled")), "engine": s.get("tun_engine", "auto"),
                "active": self.tun_active, "auto_pick": s.get("tun_engine_auto", ""),
                "supported": self.tun_supported, "error": i18n.tr(self.tun_error),
                "versions": {"singbox": self.tun_paths.version("singbox"),
                             "tun2proxy": self.tun_paths.version("tun2proxy")}}

    def _update_tun_engines(self, proxy) -> None:
        """Аккуратное обновление sing-box и tun2proxy вместе с ядром: только скачанные и только неработающие."""
        for engine, repo, download in (("singbox", tun.SINGBOX_REPO, tun.download_singbox),
                                       ("tun2proxy", tun.TUN2PROXY_REPO, tun.download_tun2proxy)):
            if not os.path.isfile(self.tun_paths.singbox if engine == "singbox" else self.tun_paths.tun2proxy):
                continue
            if self.tun_active == engine:
                continue  # работающий файл не заменить — обновится в следующий раз
            try:
                rel = dpi.latest_release(repo, proxy)
                tag = str(rel.get("tag_name") or "").lstrip("vV")
                if tag and tag != self.tun_paths.version(engine):
                    self.progress(f"Скачиваю {tun.ENGINE_NAMES[engine]} {tag}")
                    download(self.tun_paths, proxy, rel)
                    self.log(f"{tun.ENGINE_NAMES[engine]} обновлён: версия {tag}.")
            except Cancelled:
                raise
            except Exception as exc:
                self.log(f"Не удалось обновить {tun.ENGINE_NAMES[engine]}: {netutil.human_error(exc)}")

    def _after_connect(self) -> None:
        try:
            self._health_check()
            self._refresh_exit()
            if self.connected and not self._way_saving:
                self._way_saving = True
                self._remember_current()  # идут ли данные (для «Состояния») и запомнить способ для сети
        except Exception as exc:
            self.log(f"Проверка соединения: {exc}")

    def reconnect(self, urgent: bool = False) -> None:
        """Применить новые настройки: перезапустить VPN, если он работает.
        Автоматика (не человек) с не срочным изменением, пока идут данные, ждёт тишины — см. dispatcher.py."""
        if self.connected and self.current and not urgent and not self.may_apply():
            self.defer_reconnect(getattr(self._lane, "task", "") or "новые настройки")
            return
        if self.connected and self.current:
            with self._conn_lock:  # не вперемешку с подключением в другом потоке
                if self._hot_apply():
                    return
            self.connect(self.current)

    # 1.34: настройки, при смене которых ядро нужно запускать заново (порты, TUN, системный прокси, DNS туннеля).
    # Остальное — правила и выходы ядра — меняется в работающем ядре через его API, без переподключения.
    RESTART_KEYS = ("tun_enabled", "tun_engine", "system_proxy", "allow_lan", "socks_port", "http_port",
                    "lan_socks_port", "lan_http_port", "dns_encrypted", "leak_protection", "tun_compat", "lan_user", "lan_pass")

    def _restart_keys(self) -> tuple:
        s = self.settings
        return tuple(repr(s.get(k)) for k in self.RESTART_KEYS) + (repr(self._tun_apps()) if self.tun_active else "",)

    def _hot_apply(self) -> bool:
        """Применить новые настройки к работающему ядру без перезапуска: VPN не рвётся, TUN не пересоздаётся.
        Получается, если поменялись только правила маршрутов и выходы ядра (ускорение, свои маршруты, мультисервер,
        WARP, блок рекламы…). Иначе — False, и программа переподключается как раньше."""
        maker, old = getattr(self, "_cfg_maker", None), getattr(self, "_run_cfg", None)
        if not self.hot_apply_on or not maker or not old or self.awg_active or not self.current \
                or maker[0] != self.current.key or self.proc.exe != maker[1] or not self.proc.alive() \
                or getattr(self, "_run_keys", None) != self._restart_keys():
            return False
        try:
            new = maker[2]()
        except Exception as exc:  # собрать не вышло — пусть разбирается обычный путь
            self.log(f"Применение без переподключения не вышло ({exc}) — переподключаюсь.")
            return False
        plan = xray.hot_plan(old, new)
        if plan is None:
            return False
        if plan["same"]:
            return True  # в ядре ничего не меняется (например, переключатель, который ядра не касается)
        if any(xray.is_bridge_outbound(o) for o in plan["add"]):
            return False  # новому выходу нужен мост sing-box — его поднимает только полный запуск
        if not self._hot_exec(plan, maker[1]):
            self.log("Ядро не приняло новые настройки на лету — переподключаюсь.")
            return False
        self._run_cfg = new
        self._auto_live = {}  # автоправила — уже в самих настройках ядра
        self._proxy_tags = [o["tag"] for o in new["outbounds"] if o["tag"] == "proxy" or o["tag"].endswith("@proxy")]
        self._failover_tag = next((o["tag"] for o in new["outbounds"] if o["tag"] == "bk1"), "")
        self._after_path_change()
        self.log("Настройки применены без переподключения.")
        self.notify("status")
        return True

    def _hot_exec(self, plan: dict, exe: str) -> bool:
        """Порядок: новые выходы → заменённые выходы → правила целиком → лишние выходы."""
        api = self.ports.get("api")
        if not api:
            return False

        def put(name: str, obj: dict) -> str:
            path = os.path.join(self.paths.data_dir, name)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(obj, f, ensure_ascii=False)
            return path

        def call(args: list[str]) -> bool:
            return xray.api_command(self.paths, api, args, exe=exe)
        try:
            added = {o["tag"] for o in plan["add"]}
            fresh = [o for o in plan["add"] if o["tag"] not in plan["rm"]]
            if fresh and not call(["ado", put("hot-outbounds.json", {"outbounds": fresh})]):
                return False
            for o in plan["add"]:
                if o["tag"] in plan["rm"] and not (call(["rmo", o["tag"]])
                                                    and call(["ado", put("hot-outbounds.json", {"outbounds": [o]})])):
                    return False
            if plan["routing"] is not None and not call(["adrules", put("hot-rules.json", {"routing": plan["routing"]})]):
                return False
            gone = [t for t in plan["rm"] if t not in added]
            if gone and not call(["rmo", *gone]):
                return False
            return True
        except OSError:
            return False

    @property
    def core_running(self) -> bool:
        """Ядро работает: VPN, kill switch или ускорение без VPN."""
        return self.connected or self.kill_on or self.accel_core

    def kill_switch_active(self) -> bool:
        """Включён ли kill switch сейчас: сам по себе или потому что это чужая сеть (профиль сети)."""
        return bool(self.settings.get("kill_switch")) or self.net_profile.get("kill", False)

    def start_kill(self, reason: str) -> None:
        """VPN не работает, а kill switch включён: ядро без сервера, где «через VPN» — в никуда.
        Сайты, которые и так идут напрямую (российские), работают; остальное ждёт VPN. Системный прокси и TUN — на месте."""
        with self._conn_lock:
            self.progress("Закрываю интернет мимо VPN")
            server = self.current
            try:
                self._bring_up(self.KILL, self.paths.xray)
            except Exception as exc:
                # ядро не запускается совсем — системный прокси остаётся на нашем порту: браузеры тоже не уйдут мимо VPN
                self.log(f"Kill switch: ядро не запустилось ({exc}). Браузеры всё равно не пойдут мимо VPN.")
            self.connected = False
            self._vpn_wanted = False
            self.kill_on = True
            self.accel_core = False
            self.current = server
        self._kill_at = time.time()
        self.problem("kill_switch", "VPN не работает — интернет мимо VPN закрыт", reason, where="Подключение",
                     fix="Программа пробует подключиться снова каждые 20 секунд. Нажми «Отключить», "
                         "чтобы открыть интернет без VPN.", level="error")
        self.log(f"Kill switch: {reason}. Сайты, которые идут через VPN, закрыты, пока VPN не заработает.")
        self.notify("status")

    def _kill_retry(self) -> None:
        """Kill switch: снова пробуем подключиться — к тому же серверу, потом к лучшему."""
        cands: list = []
        for x in (self.current, self.best()):
            if x is not None and all(x.key != y.key for y in cands):
                cands.append(x)
        for srv in cands:
            self.check_stop()
            try:
                self.connect(srv)
                self.log(f"Kill switch: VPN снова работает ({srv.name}).")
                return
            except Exception as exc:
                self.log(f"Kill switch: не подключилось ({exc}).")
        self.start_kill("сервер по-прежнему недоступен")

    def _recover(self, server: Server) -> None:
        """Ядро неожиданно остановилось: переподключаемся; не вышло — kill switch или честно отключаемся."""
        self._lane.why = "ядро неожиданно остановилось"
        try:
            self.connect(server)
        except Cancelled:
            raise
        except Exception as exc:
            if self.kill_switch_active():
                self.start_kill(f"не удалось переподключиться: {exc}")
            else:
                self._take_down()
                raise

    def disconnect(self, quiet: bool = False) -> None:
        """Отключить VPN."""
        was = self.connected
        self._vpn_wanted = False
        if was and not quiet:
            self._journal("disconnect", self.current)
        self.vpn_until = 0.0
        self._take_down()
        if was and not quiet:
            self.log("Отключено.")
        if not self._closing:
            self.notify("status")
            self.notify("live")

    def _take_down(self) -> None:
        with self._conn_lock:
            self.kill_on = False
            self.accel_core = False
            self.resolve("kill_switch")
            self.tun_proc.stop()
            self.proc.stop()
            self.bridge.stop()
            self._tun_sig = None
            self.connected = False
            self._vpn_wanted = False
            if self.tun_active:
                self.tun_active = ""
                self._rebind_byedpi()
                self._phys_ip = ""
            if self.settings.get("proxy_backup_port") or sysproxy.is_ours(self.settings["http_port"]):
                sysproxy.restore(self.settings.get("proxy_backup"))
                self.settings["proxy_backup"] = None
                self.settings["proxy_backup_port"] = None
            try:
                os.remove(self.paths.pid_file)
            except OSError:
                pass
            self.live.update(ping=None, proxy_down=0.0, proxy_up=0.0, direct_down=0.0, direct_up=0.0,
                             exit_ip="", exit_loc="")
            self._after_path_change()  # VPN выключен: ответы DNS, полученные через VPN, больше не годятся

    def _refresh_exit(self) -> None:
        if not self.connected:
            return
        info = services.exit_info(self.ports.get("health"))
        if info["ip"]:
            self.live["exit_ip"], self.live["exit_loc"] = info["ip"], info["loc"]
            self.notify("live")

    # ---------- сервисы ----------

    def check_services(self) -> dict:
        self.progress("Проверяю сервисы")
        paths: dict = {"direct": self._direct_http()}
        if self.connected:
            paths["vpn"] = self.ports["health"]
            paths["current"] = self.ports["http"]
        else:
            paths["vpn"] = False
            paths["current"] = False
            self.log("Не подключено — сервисы проверены только напрямую. Подключись, чтобы проверить через VPN.")
        self.service_results = services.check_all(
            paths, on_result=lambda name, col, r: self.notify("service", name=name, column=col, result=r),
            stop_event=self.stop_event)
        self.notify("services")
        self.check_stop()
        if self.connected and self.settings.get("multi_enabled", True):
            self.multi_check(self.service_results)
        if self.connected and self.tg_check():
            self.reconnect()
        bad, outside = services.split_failures(self.service_results)
        for n in bad:
            detail = self.service_results[n].get("current", {}).get("detail") or ""
            if detail:
                self.log(f"{n}: {detail}.")
        if outside:
            self.log("Не отвечают даже без VPN — это не из-за программы: " + ", ".join(outside) + ".")
        if self.connected:
            self.log("Все сервисы открываются." if not bad else "Не открываются: " + ", ".join(bad) + ".")
            if bad:
                self.problem("services", "Не открываются сервисы: " + ", ".join(bad), where="Сервисы",
                             fix="Нажми «Исправить автоматически» на вкладке «Сервисы».")
            else:
                self.resolve("services")
        return self.service_results

    def autofix(self, results: dict | None = None) -> list[str]:
        """Если сервис не работает «как сейчас», но работает другим путём — добавляем правило."""
        results = results or self.service_results
        if not results or not self.connected:
            return []
        changes = []
        add_proxy, add_direct = [], []
        routes = self.settings.get("routes") or {}
        for svc in services.SERVICES:
            if f"svc:{svc['name']}" in routes:
                continue  # маршрут выбран вручную (сервер, свой прокси, обход) — не трогаем
            r = results.get(svc["name"], {})
            cur = r.get("current", {}).get("state")
            if cur not in (services.BLOCKED, services.REGION):
                continue
            if svc.get("russian"):
                if r.get("direct", {}).get("state") in (services.OK, services.SLOW):
                    add_direct += svc["domains"]
                    changes.append(f"{svc['name']} → напрямую")
            elif r.get("vpn", {}).get("state") in (services.OK, services.SLOW):
                add_proxy += svc["domains"]
                changes.append(f"{svc['name']} → через VPN")
        if add_proxy:
            self._add_to_list("proxy_list", add_proxy)
        if add_direct:
            self._add_to_list("direct_list", add_direct)
        if changes:
            self.log("Поправил маршруты: " + ", ".join(changes) + ".")
            self.notify("settings")
            self.reconnect()
        return changes

    # ---------- автоподбор для сайтов ----------
    # Новый сайт в журнале ядра → фоновая проверка → правило. Не открывается напрямую, а через VPN открывается —
    # сам уходит в VPN; через VPN закрыт для страны сервера — на другой сервер. Правило добавляется на лету
    # (API ядра), без переподключения. Ручные правила всегда главнее: сайты с ними автоподбор не трогает.
    # Приватность: сайты, которые сейчас идут через VPN, напрямую не проверяются — провайдер их не увидит.
    # В режиме «всё через VPN» сайт, который не открывается ни через один сервер, программа сама напрямую
    # не пускает и не проверяет — спрашивает человека (`_vpn_site_ask`).

    AUTO_SEEN_DAYS = 3        # проверенный и нормально работающий сайт снова проверяется не раньше
    AUTO_IGNORE_DAYS = 30     # убранное вручную автоправило не возвращается
    AUTO_MAX_PER_HOUR = 120
    AUTO_HEAVY_PER_HOUR = 15  # проверок через другие серверы (каждая — временное ядро) в час

    def _auto_init(self) -> None:
        self._auto_q: collections.deque = collections.deque(maxlen=100)
        self._auto_queued: set[str] = set()
        self._auto_event = threading.Event()
        self._auto_times: collections.deque = collections.deque(maxlen=self.AUTO_MAX_PER_HOUR)
        self._auto_pause_until = 0.0
        self._auto_live: dict[str, str] = {}   # запись → ruleTag, добавленные на лету в работающее ядро
        self._auto_api_ok = True
        self._auto_heavy: collections.deque = collections.deque(maxlen=self.AUTO_HEAVY_PER_HOUR)
        self.vpn_suspects: collections.deque = collections.deque(maxlen=20)  # «не открывается через VPN» — вопросы
        self._vpn_site_asked: set[str] = set()
        self._vpn_ask_times: collections.deque = collections.deque(maxlen=10)
        threading.Thread(target=self._auto_worker, daemon=True).start()

    def _auto_covered(self, host: str) -> bool:
        """Есть ли для сайта своё правило, маршрут сервиса или обход замедлений — тогда автоподбор не нужен."""
        s = self.settings
        if routing.user_rule(host, s):
            return True
        h = host.lower()
        for key, spec in (s.get("routes") or {}).items():
            if key.startswith("site:"):
                v = key[5:].lower()
                if h == v or h.endswith("." + v):
                    return True
            elif key.startswith("svc:"):
                svc = next((x for x in services.SERVICES if x["name"] == key[4:]), None)
                if svc and any(h == d or h.endswith("." + d) for d in svc["domains"]):
                    return True
        for d in self.dpi_domains() if self.dpi_mode else []:
            if h == d or h.endswith("." + d):
                return True
        return False

    def _auto_offer(self, host: str, outbound: str, port: int) -> None:
        """Из журнала ядра: новый адрес. Ставит его в очередь проверки, если это нужно."""
        s = self.settings
        if not s.get("auto_routes", True) or not self.connected or outbound not in ("direct", "proxy") \
                or port not in (80, 443):
            return
        h = host.lower().strip(".")
        if not h or "." not in h or routing.is_ip_entry(h) or h.endswith((".local", ".lan", ".arpa")):
            return
        entry = self._auto_entry(h)
        now = time.time()
        auto = s.get("auto_sites") or {}
        seen = s.get("auto_seen") or {}
        if entry in auto or entry in self._auto_queued:
            return
        mark = seen.get(entry)
        if mark and now - float(mark.get("at", 0)) < (self.AUTO_IGNORE_DAYS if mark.get("ignore") else self.AUTO_SEEN_DAYS) * 86400:
            return
        if self._auto_covered(h):
            return
        self._auto_queued.add(entry)
        self._auto_q.append((entry, h, outbound, 443 if port == 443 else 80))
        self._auto_event.set()

    # общие CDN и хостинги: на одном основном домене тысячи чужих сайтов — правило ставим на сам адрес
    SHARED_HOSTS = frozenset("""cloudfront.net akamaized.net akamaihd.net akamai.net edgekey.net edgesuite.net
        fastly.net fastlylb.net b-cdn.net cdn77.org azureedge.net azurefd.net amazonaws.com googleusercontent.com
        r2.dev workers.dev pages.dev github.io vercel.app netlify.app herokuapp.com firebaseapp.com web.app
        appspot.com blogspot.com wixsite.com tilda.ws ucoz.ru narod.ru""".split())

    def _auto_entry(self, host: str) -> str:
        entry = routing.site_entry(host)
        return host if entry in self.SHARED_HOSTS else entry

    def _auto_mark(self, entry: str, ignore: bool = False) -> None:
        seen = self.settings.setdefault("auto_seen", {})
        seen[entry] = {"at": time.time(), **({"ignore": True} if ignore else {})}
        if len(seen) > 3000:  # не копим бесконечно: выкидываем самые старые
            for k, _ in sorted(seen.items(), key=lambda kv: kv[1].get("at", 0))[:500]:
                seen.pop(k, None)

    def _auto_worker(self) -> None:
        while not self._closing:
            self._auto_event.wait(5)
            self._auto_event.clear()
            while self._auto_q and not self._closing:
                if not self.connected or time.time() < self._auto_pause_until:
                    self._auto_q.clear()
                    self._auto_queued.clear()
                    break
                if len(self._auto_times) >= self.AUTO_MAX_PER_HOUR and time.time() - self._auto_times[0] < 3600:
                    break  # не больше 120 проверок в час
                entry, host, outbound, port = self._auto_q.popleft()
                self._auto_times.append(time.time())
                try:
                    self._auto_probe(entry, host, outbound, port)
                except Exception as exc:  # проверка одного сайта не должна ломать остальные
                    self.log(f"Автоподбор: {entry}: {exc}")
                finally:
                    self._auto_queued.discard(entry)
                time.sleep(0.3)

    def _auto_probe(self, entry: str, host: str, outbound: str, port: int) -> None:
        url = f"{'https' if port == 443 else 'http'}://{host}/"
        good = lambda r: bool(r) and r["state"] in (services.OK, services.SLOW)  # noqa: E731
        if outbound == "direct":
            r = services.check_url(url, self._direct_http(), region_sensitive=False, timeout=6)
            if good(r):
                # открывается, но качается ли? Частая поломка: страница есть, а картинки и видео — нет
                if port == 443 and self.settings.get("auto_stall", True):
                    st = services.stall_test(host, self._direct_http())
                    if st["state"] == services.STALL_STALL:
                        sv = services.stall_test(host, self.ports["health"])
                        if sv["state"] in (services.STALL_OK, services.STALL_SMALL):
                            self._auto_add(entry, {"via": "proxy",
                                                   "why": f"напрямую {st['detail']}: картинки и видео не грузятся"})
                            return
                self._auto_mark(entry)
                return
            if not self.connected:
                return
            rv = services.check_url(url, self.ports["health"], region_sensitive=True, timeout=10)
            if not good(rv):
                self._auto_mark(entry)  # не открывается вообще — сайт лежит, правило не поможет
                return
            # напрямую не открылся, а через VPN открылся. Сначала убедимся, что у нас вообще есть интернет напрямую
            # (иначе при сбое провайдера всё подряд уехало бы в VPN)
            ctl = services.check_url("https://ya.ru/", self._direct_http(), region_sensitive=False, timeout=6)
            if not good(ctl):
                self._auto_pause_until = time.time() + 600
                self.log("Автоподбор: напрямую не открывается ничего — похоже на сбой сети, подожду 10 минут.")
                return
            self._auto_add(entry, {"via": "proxy", "why": f"напрямую: {r['detail']}"})
            return
        # сайт идёт через VPN: проверяем только через VPN (напрямую не трогаем — провайдер не должен его видеть)
        rv = services.check_url(url, self.ports["health"], region_sensitive=True, timeout=10)
        if rv["state"] == services.BLOCKED:
            # не соединилось. Если сейчас подводит сам VPN — сайт ни при чём: проверим его в другой раз
            if self._ping_failures or self.kill_on:
                return
            time.sleep(1)
            rv = services.check_url(url, self.ports["health"], region_sensitive=True, timeout=12)
        if good(rv) or rv["state"] not in (services.REGION, services.BLOCKED):
            self._auto_mark(entry)
            return
        now = time.time()
        if len(self._auto_heavy) >= self.AUTO_HEAVY_PER_HOUR and now - self._auto_heavy[0] < 3600:
            return  # другие серверы уже много раз проверяли за этот час — сайт проверится, когда откроют снова
        self._auto_heavy.append(now)
        srv = self._auto_other_server(url)
        if srv:
            self._auto_add(entry, {"via": "server", "server": srv.key, "server_name": srv.name,
                                   "why": f"через «{self.current.name if self.current else '?'}»: {rv['detail']}"})
            return
        self._auto_mark(entry)
        main_page = host in (entry, "www." + entry) and entry not in self.SHARED_HOSTS
        if self.settings.get("mode", "vpn") == "vpn" and main_page:
            self._vpn_site_ask(entry, rv["detail"])
        elif rv["state"] == services.REGION:
            self.log(f"Автоподбор: {entry} закрыт для страны сервера, а другого рабочего сервера не нашлось.")

    VPN_ASK_PER_10MIN = 3

    def _vpn_site_ask(self, site: str, detail: str) -> None:
        """Сайт не открывается ни через один сервер. Без VPN он, возможно, работает, но проверять его напрямую
        без спроса нельзя (провайдер увидит сайт) — спрашиваем: пустить напрямую?"""
        if not self.settings.get("auto_ask_direct", True) or site in self._vpn_site_asked:
            return
        now = time.time()
        if sum(1 for t in self._vpn_ask_times if now - t < 600) >= self.VPN_ASK_PER_10MIN:
            return
        self._vpn_site_asked.add(site)
        self._vpn_ask_times.append(now)
        item = {"site": site, "detail": detail, "at": now}
        self.vpn_suspects = collections.deque([x for x in self.vpn_suspects if x["site"] != site], maxlen=20)
        self.vpn_suspects.appendleft(item)
        self.log(f"Автоподбор: {site} не открывается через VPN ни через один сервер ({detail}). "
                 f"Если без VPN он работает — ответь «Напрямую» в окне программы.")
        self.notify("vpn_site", item=dict(item, detail=i18n.tr(detail)))
        lang_en = self.settings.get("lang") == "en"
        self.tray_queue.append((
            "Site doesn't open through the VPN" if lang_en else "Сайт не открывается через VPN",
            (f"{site} doesn't open through any server. Open the app to send it direct."
             if lang_en else f"{site} не открывается ни через один сервер. Открой программу, чтобы пустить его напрямую.")))

    def vpn_site_answer(self, site: str, direct: bool) -> str:
        """Ответ на «сайт не открывается через VPN»: пустить напрямую (своё правило) или оставить через VPN."""
        site = self.site_key(site, main_domain=False)
        self.vpn_suspects = collections.deque([x for x in self.vpn_suspects if x["site"] != site], maxlen=20)
        if direct:
            self.route_site(site, "direct", main_domain=False)
        else:
            self._auto_mark(site, ignore=True)  # больше не спрашивать
            self.log(f"{site}: оставил через VPN, больше не спрошу.")
            self.save()
            self.notify("settings")
        return site

    def _auto_other_server(self, url: str) -> Server | None:
        """Другой сервер (другой страны), через который сайт открывается."""
        if not self.current or not self.proc.alive():
            return None
        exe = self.proc.exe
        cur_cc = countries.detect(self.current.name)[0]
        cands = [x for x in tester.ranked(self.servers, key=self._rank_key())
                 if x.key != self.current.key and x.supported and self.paths.exe_for(x) == exe and x.engine == "xray"]
        cands.sort(key=lambda x: countries.detect(x.name)[0] == cur_cc)  # сначала другие страны
        cands = cands[:3]
        if not cands:
            return None
        ports = netutil.find_free_ports(len(cands), avoid=tester.RESERVED_PORTS)
        proc = XrayProcess(self.paths)
        try:
            proc.start(xray.build_test_config(cands, ports, None, self._version_for(exe)), os.path.join(self.paths.data_dir, "auto_test.json"),
                       wait_for=ports, exe=exe)
            for srv, p in zip(cands, ports):
                r = services.check_url(url, p, region_sensitive=True, timeout=10)
                if r["state"] in (services.OK, services.SLOW):
                    return srv
        except XrayError:
            return None
        finally:
            proc.stop()
        return None

    def _auto_add(self, entry: str, spec: dict) -> None:
        spec = dict(spec, at=time.time())
        self.settings.setdefault("auto_sites", {})[entry] = spec
        self.save()
        where = "через VPN" if spec["via"] == "proxy" else f"через сервер «{spec.get('server_name', '?')}»"
        self.log(f"Автоподбор: {entry} — {where} ({spec.get('why', '')}).")
        self.notify("info", text=f"{entry}: теперь {where}")
        self.notify("settings")
        if not self._auto_apply_live(entry, spec):
            self._auto_reconnect_soon()

    def _auto_rule(self, entry: str, tag: str) -> dict:
        domains, ips, _ = routing.split_entries(entry)
        rule = {"type": "field", "ruleTag": f"auto-{len(self._auto_live)}-{entry}"[:60], "outboundTag": tag}
        if domains:
            rule["domain"] = domains
        if ips:
            rule["ip"] = ips
        return rule

    def _auto_apply_live(self, entry: str, spec: dict) -> bool:
        """Добавить правило в работающее ядро через его API — без переподключения. False — не вышло."""
        if not self._auto_api_ok or not self.connected or not self.proc.alive() or self.conn_busy():
            return False
        exe = self.proc.exe
        tag = "proxy"
        tmp_o = os.path.join(self.paths.data_dir, "auto-outbound.json")
        tmp_r = os.path.join(self.paths.data_dir, "auto-rule.json")
        try:
            if spec["via"] == "server":
                srv = self.find(spec.get("server", ""))
                if not srv or self.paths.exe_for(srv) != exe:
                    return False
                tag = f"auto{len(self._auto_live)}"
                obs = xray.proxy_outbounds(srv, tag, self._use_mask(srv), self._version_for(exe), self.tun_bind)
                with open(tmp_o, "w", encoding="utf-8") as f:
                    json.dump({"outbounds": obs}, f, ensure_ascii=False)
                if not xray.api_command(self.paths, self.ports["api"], ["ado", tmp_o], exe=exe):
                    self._auto_api_ok = False
                    return False
            rule = self._auto_rule(entry, tag)
            with open(tmp_r, "w", encoding="utf-8") as f:
                json.dump({"routing": {"domainStrategy": "IPIfNonMatch", "rules": [rule]}}, f, ensure_ascii=False)
            if not xray.api_command(self.paths, self.ports["api"], ["adrules", "-append", tmp_r], exe=exe):
                self._auto_api_ok = False  # эта версия ядра не умеет — дальше применяем переподключением
                return False
        except OSError:
            return False
        self._auto_live[entry] = rule["ruleTag"]
        return True

    def _auto_reconnect_soon(self) -> None:
        """Правило не добавилось на лету — переподключаемся (одним разом для нескольких сайтов подряд)."""
        if getattr(self, "_auto_reconnect_pending", False):
            return
        self._auto_reconnect_pending = True

        def later():
            time.sleep(5)
            self._auto_reconnect_pending = False
            if self.connected:
                self.run_task("Применяю автоподбор", self.reconnect, lane="conn")
        threading.Thread(target=later, daemon=True).start()

    def _auto_plan(self, main: Server, exe: str, pins: dict) -> list[dict]:
        """Автоправила для конфига ядра (до встроенных списков)."""
        out = []
        for entry, spec in (self.settings.get("auto_sites") or {}).items():
            if self._auto_covered(entry):
                continue  # потом появилось своё правило — оно главнее
            domains, ips, _ = routing.split_entries(entry)
            item = {"domains": domains, "ips": ips, "auto": True}
            if spec.get("via") == "server":
                srv = self.find(spec.get("server", ""))
                if not srv or not srv.supported or srv.key == main.key or self.paths.exe_for(srv) != exe:
                    item["tag"] = "proxy"
                else:
                    item.update(tag=pins.setdefault(srv.key, f"pin{len(pins)}"), server=srv, mask=self._use_mask(srv))
            else:
                item["tag"] = "proxy"
            out.append(item)
        return out

    def auto_state(self) -> dict:
        s = self.settings
        items = []
        for entry, spec in sorted((s.get("auto_sites") or {}).items(), key=lambda kv: -kv[1].get("at", 0)):
            items.append({"site": entry, "via": spec.get("via"), "server": spec.get("server_name", ""),
                          "why": i18n.tr(spec.get("why", "")), "at": spec.get("at", 0)})
        return {"enabled": bool(s.get("auto_routes", True)), "items": items[:300], "total": len(items),
                "checked": len(s.get("auto_seen") or {}), "queue": len(self._auto_q)}

    def auto_forget(self, entry: str, pin: bool = False) -> None:
        """Убрать автоправило. pin=True — закрепить: сделать своим маршрутом с тем же выбором."""
        s = self.settings
        spec = (s.get("auto_sites") or {}).pop(entry, None)
        if spec is None:
            raise RuntimeError("Такого автоправила нет.")
        if pin:
            target = f"server:{spec['server']}" if spec.get("via") == "server" else "proxy"
            try:
                self.route_site(entry, target, main_domain=False)
            except RuntimeError:
                self.route_site(entry, "proxy", main_domain=False)
            self.log(f"Автоподбор: {entry} — закреплено как своё правило.")
        else:
            self._auto_mark(entry, ignore=True)  # больше сам не добавит
            self.log(f"Автоподбор: {entry} — правило убрано.")
        self.save()
        self.notify("settings")

    def auto_clear(self) -> None:
        """Начать подбор заново: убрать автоправила и забыть проверки (кроме сайтов, убранных вручную)."""
        s = self.settings
        s["auto_sites"] = {}
        s["auto_seen"] = {k: v for k, v in (s.get("auto_seen") or {}).items() if v.get("ignore")}
        self.save()
        self.log("Автоподбор: все автоправила убраны, подбор начнётся заново.")
        self.notify("settings")

    # ---------- Мультисервер ----------

    def _multi_routes(self, main: Server, exe: str) -> list[dict]:
        """Дополнительные серверы для сервисов, которые не открываются через основной."""
        s = self.settings
        if not s.get("multi_enabled", True):
            return []
        by_server: dict[str, list[str]] = {}
        manual = self._manual_services()
        for name, key in (s.get("multi_map") or {}).items():
            srv = self.find(key)
            svc = next((x for x in services.SERVICES if x["name"] == name), None)
            if not srv or not svc or not srv.supported or srv.key == main.key or self.paths.exe_for(srv) != exe \
                    or name in manual:
                continue
            by_server.setdefault(srv.key, []).extend(svc["domains"])
        ips: dict[str, list[str]] = {}
        tg = self._tg_target(main, exe)
        if tg:
            by_server.setdefault(tg.key, []).extend(d for d in routing.TELEGRAM_DOMAINS if d not in by_server[tg.key])
            ips[tg.key] = list(routing.TELEGRAM_IPS)
        return [{"tag": f"multi{i}", "server": self.find(key), "domains": doms, "ips": ips.get(key, []),
                 "mask": self._use_mask(self.find(key))}
                for i, (key, doms) in enumerate(by_server.items())]

    # ---------- 1.36: Telegram-путь ----------

    TG_EVERY = 3 * 3600   # как часто заново искать самый быстрый для Telegram сервер
    TG_MARGIN = 0.8       # другой сервер берём, только если он заметно быстрее основного (на 20 %)

    def _tg_target(self, main: Server, exe: str) -> Server | None:
        """Сервер Telegram-пути, если он не основной и годится для этого ядра; иначе None (Telegram — через основной)."""
        s = self.settings
        if not s.get("tg_route", True) or "Telegram" in self._manual_services():
            return None
        srv = self.find(s.get("tg_server") or "")
        if not srv or srv.key == main.key or not srv.supported or srv.engine == "awg" or self.paths.exe_for(srv) != exe:
            return None
        return srv

    def tg_check(self, force: bool = False) -> bool:
        """Telegram-путь: через временное ядро меряет, как быстро Telegram отвечает через основной сервер, несколько
        лучших других и варианты своего протокола для UDP (звонки), и ведёт Telegram (сайты и сети по IP) через
        самый быстрый. True — выбор поменялся (нужно применить)."""
        s = self.settings
        if not s.get("tg_route", True) or not self.connected or not self.current \
                or "Telegram" in self._manual_services() or self.current is self.ACCEL \
                or not any(x["name"] == "Telegram" for x in services.SERVICES):
            return False
        if not force and time.time() - float(s.get("tg_checked_at") or 0) < self.TG_EVERY:
            return False
        exe = self.proc.exe
        pool = [x for x in tester.ranked(self.servers, key=self._rank_key())
                if x.key != self.current.key and self.paths.exe_for(x) == exe and x.engine != "awg" and not x.stub]
        fast_udp = [x for x in pool if dialect.kind(x) in ("quic", "udp")]
        cands, seen = [], set()
        for x in [self.current] + pool[:4] + fast_udp[:2]:
            if x.key not in seen and x.supported:
                seen.add(x.key)
                cands.append(x)
        old = s.get("tg_server") or ""
        scores: dict[str, float] = {}
        if len(cands) > 1:
            self.progress("Telegram-путь: ищу самый быстрый для Telegram сервер")
            ports = netutil.find_free_ports(len(cands), avoid=tester.RESERVED_PORTS)
            proc = XrayProcess(self.paths)
            try:
                proc.start(xray.build_test_config(cands, ports, None, self._version_for(exe)), self.paths.test_config,
                           wait_for=ports, exe=exe)
                for srv, port in zip(cands, ports):
                    self.check_stop()
                    got = services.tg_probe(port)
                    if got is not None:
                        scores[srv.key] = got
            except XrayError as exc:
                self.log(f"Telegram-путь: не удалось проверить серверы ({exc}).")
                return False
            finally:
                proc.stop()
        s["tg_checked_at"] = time.time()
        best = min(scores, key=scores.get) if scores else ""
        main_ms = scores.get(self.current.key)
        new = "" if not best or best == self.current.key or (main_ms is not None and scores[best] > main_ms * self.TG_MARGIN) \
            else best
        s["tg_server"] = new
        self.save()
        if new != old:
            srv = self.find(new)
            self.log(f"Telegram-путь: Telegram — через «{srv.name}» (он быстрее для Telegram)." if srv else
                     "Telegram-путь: Telegram — через основной сервер.")
        return new != old

    def tg_state(self) -> dict:
        s = self.settings
        srv = self.find(s.get("tg_server") or "")
        cc, clean = countries.detect(srv.name) if srv else ("", "")
        return {"enabled": bool(s.get("tg_route", True)), "server": clean, "cc": cc,
                "checked_at": s.get("tg_checked_at", 0), "socks": int(s.get("socks_port") or 0)}

    def multi_check(self, results: dict | None = None) -> dict:
        """Мультисервер: ищет для «сломанных» на основном сервере сервисов другой сервер, где они работают."""
        s = self.settings
        if not s.get("multi_enabled", True) or not self.connected or not self.current:
            return {}
        results = results or self.service_results or {}
        manual = self._manual_services()  # где маршрут выбран вручную, Мультисервер не вмешивается
        bad = [svc for svc in services.SERVICES if not svc.get("russian") and svc["name"] not in manual
               and results.get(svc["name"], {}).get("vpn", {}).get("state") in (services.BLOCKED, services.REGION)]
        old = dict(s.get("multi_map") or {})
        new: dict[str, str] = {}
        if bad:
            exe = self.proc.exe
            cands = [x for x in tester.ranked(self.servers, key=self._rank_key())
                     if x.key != self.current.key and self.paths.exe_for(x) == exe and x.engine != "awg"][:4]
            names = ", ".join(svc["name"] for svc in bad)
            if cands:
                self.progress(f"Мультисервер: ищу серверы для {names}")
                ports = netutil.find_free_ports(len(cands), avoid=tester.RESERVED_PORTS)
                proc = XrayProcess(self.paths)
                try:
                    proc.start(xray.build_test_config(cands, ports, None, self._version_for(exe)), self.paths.test_config,
                               wait_for=ports, exe=exe)
                    for svc in bad:
                        self.check_stop()
                        for srv, port in zip(cands, ports):
                            if services.check_service(svc, port)["state"] in (services.OK, services.SLOW):
                                new[svc["name"]] = srv.key
                                break
                except XrayError as exc:
                    self.log(f"Мультисервер: не удалось проверить другие серверы ({exc}).")
                    new = old
                finally:
                    proc.stop()
            for svc in bad:
                if svc["name"] in new:
                    srv = self.find(new[svc["name"]])
                    if old.get(svc["name"]) != new[svc["name"]]:
                        self.log(f"Мультисервер: {svc['name']} → через «{srv.name if srv else '?'}».")
                else:
                    self.log(f"Мультисервер: для {svc['name']} не нашлось рабочего сервера.")
        s["multi_map"] = new
        s["multi_checked_at"] = time.time()
        self.save()
        if new != old:
            if not new:
                self.log("Мультисервер: все сервисы снова работают через основной сервер.")
            self.reconnect()
        self.notify("status")
        return new

    def multi_state(self) -> dict:
        s = self.settings
        items = []
        for name, key in (s.get("multi_map") or {}).items():
            srv = self.find(key)
            if srv:
                cc, clean = countries.detect(srv.name)
                items.append({"service": name, "server": clean, "cc": cc, "key": key})
        return {"enabled": bool(s.get("multi_enabled", True)), "map": items, "checked_at": s.get("multi_checked_at", 0)}

    def check_site(self, raw: str) -> dict:
        """«Проверить сайт»: пробует открыть сайт напрямую, через VPN, через другие серверы и как сейчас
        и сам выбирает рабочий путь. Человек сам попросил проверить — поэтому и напрямую тоже."""
        url = (raw or "").strip()
        if not url:
            raise RuntimeError("Вставь адрес сайта, например example.com.")
        if "://" not in url:
            url = "https://" + url
        host = (urlsplit(url).hostname or "").lower()
        if "." not in host:
            raise RuntimeError("Не похоже на адрес сайта. Пример: example.com.")
        self.progress(f"Проверяю сайт {host}")
        good = lambda r: bool(r) and r["state"] in (services.OK, services.SLOW)  # noqa: E731
        entry = routing.site_entry(host)
        res: dict = {}
        action, verdict, server_name = "", "", ""
        paths: dict = {"direct": self._direct_http()}
        if self.connected:
            paths.update(vpn=self.ports["health"], current=self.ports["http"])
        for column, port in paths.items():
            self.check_stop()
            res[column] = services.check_url(url, port, region_sensitive=True)
        if not self.connected:
            verdict = ("Сайт открывается без VPN." if good(res["direct"]) else
                       "Без VPN сайт не открывается. Подключись — программа проверит его через VPN и сама настроит.")
        elif good(res["current"]):
            verdict = ("Сайт отвечает. Если в браузере он всё равно не работает (просит выключить VPN, капча по кругу), "
                       "выбери ниже, как его открывать.")
        elif good(res["vpn"]):
            self._add_to_list("proxy_list", [entry])
            action = "proxy"
            verdict = f"Сайт открывается только через VPN — добавил {entry} в «Всегда через VPN»."
        else:
            # через этот сервер не открывается: сначала другие серверы (сайт остаётся за VPN), потом напрямую
            other = self._auto_other_server(url)
            if other:
                res["other"] = {"state": services.OK, "detail": other.name, "ms": None}
                self.route_site(entry, f"server:{other.key}", main_domain=False)
                action, server_name = "server", other.name
                verdict = f"Через этот сервер сайт не открывается, а через «{other.name}» — да. Теперь {entry} идёт через него."
            elif good(res["direct"]):
                self.route_site(entry, "direct", main_domain=False)
                action = "direct"
                verdict = (f"Через VPN сайт не открывается ни через один сервер, а без VPN — открывается. "
                           f"Теперь {entry} идёт напрямую.")
            else:
                verdict = ("Сайт не открывается ни напрямую, ни через серверы подписки. Похоже, он сейчас не работает "
                           "или закрыт для этих стран.")
        if action:
            self.save()
            self.notify("settings")
            if action in ("proxy", "server", "direct"):
                self.reconnect()
            res["after"] = services.check_url(url, self.ports["http"] if self.connected else self._direct_http(),
                                              region_sensitive=True)
            verdict += " Проверил: теперь открывается." if good(res["after"]) else " Но и так пока не открывается."
        self.vpn_suspects = collections.deque([x for x in self.vpn_suspects if x["site"] != entry], maxlen=20)
        self.log(f"Проверка сайта {host}: {verdict}")
        result = {"host": host, "site": entry, "results": res, "verdict": i18n.tr(verdict), "action": action,
                  "route": self._site_choice(entry), "server": server_name}
        self.notify("site", result=result)
        return result

    def _site_choice(self, entry: str) -> str:
        """Текущий свой выбор для сайта (как в «Своих маршрутах»): auto / proxy / direct / block / server:… / …"""
        spec = (self.settings.get("routes") or {}).get(f"site:{entry}")
        if spec:
            return self._route_value(spec)
        return routing.user_rule(entry, self.settings) or "auto"

    # ---------- «Сайт работает не полностью» ----------

    REPAIR_WINDOW = 20      # адреса, к которым обращались за столько секунд до и после захода на сайт
    REPAIR_LOOKBACK = 900   # заход на сайт ищем за последние 15 минут
    REPAIR_MAX = 25

    def _related_hosts(self, site: str) -> list[tuple[str, str]]:
        """Адреса, которые загружал сайт (картинки, видео, CDN): к ним обращались вместе с ним.
        → [(адрес, куда шёл)], сначала свои поддомены, потом самые «совпадающие» по времени."""
        now = time.time()
        log = [x for x in list(self._host_log) if now - x[0] < self.REPAIR_LOOKBACK]
        mine = lambda h: h == site or h.endswith("." + site)  # noqa: E731
        hits = [t for t, h, _ in log if mine(h)]
        if not hits:
            return []
        score: dict[str, int] = {}
        route: dict[str, str] = {}
        for t, h, out in log:
            route[h] = out
            if mine(h) or any(abs(t - x) <= self.REPAIR_WINDOW for x in hits):
                score[h] = score.get(h, 0) + (1000 if mine(h) else 1)
        ranked = sorted(score, key=lambda h: -score[h])
        return [(h, route[h]) for h in ranked[:self.REPAIR_MAX]]

    def repair_site(self, raw: str) -> dict:
        """Сайт открывается, но не работает целиком (картинки, видео): проверить всё, что он загружал,
        разными путями и пустить сломанное туда, где оно работает."""
        text = (raw or "").strip()
        if "://" not in text:
            text = "https://" + text
        host = (urlsplit(text).hostname or "").lower()
        if "." not in host:
            raise RuntimeError("Не похоже на адрес сайта. Пример: example.com.")
        if not self.connected:
            raise RuntimeError("Сначала подключись к VPN: программа сравнит, как сайт работает напрямую и через VPN.")
        site = routing.site_entry(host)
        self.progress(f"Чиню сайт {site}")
        related = self._related_hosts(site)
        seen_site = bool(related)
        if not related:
            related = [(host, "")] + ([("www." + site, "")] if host == site else [])
        out, fixes, bad_others = [], 0, []
        direct_fixes = 0
        other_ports: list | None = None
        proc = None
        okk = lambda st: st["state"] in (services.STALL_OK, services.STALL_SMALL)  # noqa: E731
        opened: dict[str, list[str]] = {}   # 1.32.1: ключ сервера → какие из сломанных адресов он открыл
        fail_cur: list[str] = []            # адреса, которые не открываются через текущий сервер
        pending: list[tuple[dict, str, bool, str]] = []  # (item, entry, своё правило, что сломано)
        switched = None
        try:
            for h, route in related:
                self.check_stop()
                self.progress(f"Чиню сайт {site}: {h}")
                item = {"host": h, "route": route, "state": "", "detail": "", "fix": ""}
                out.append(item)
                if route == "block":
                    item.update(state="blocked", detail="закрыт своим правилом «Блокировать»")
                    continue
                if routing.is_ip_entry(h):
                    item.update(state="skip")
                    continue
                direct = route == "direct" or (not route and not routing.user_rule(h, self.settings)
                                               and self._route_of(h) == "direct")
                st = services.stall_test(h, self._direct_http() if direct else self.ports["health"])
                item.update(state=st["state"], detail=st["detail"])
                if okk(st):
                    continue
                entry = self._auto_entry(h)
                covered = self._auto_covered(h)
                if covered:
                    item["detail"] = (item["detail"] + "; " if item["detail"] else "") + "есть своё правило"
                if direct:
                    sv = services.stall_test(h, self.ports["health"])
                    if okk(sv):
                        if covered:
                            item["works"] = "proxy"
                        else:
                            self._auto_add(entry, {"via": "proxy", "why": f"чинил «{site}»: напрямую {st['detail'] or 'не открывается'}"})
                            item["fix"] = "proxy"
                            fixes += 1
                        continue
                else:
                    fail_cur.append(h)
                # через этот сервер не работает — пробуем другие серверы (все, что поднялись, — чтобы найти лучший)
                if other_ports is None:
                    other_ports, proc = self._repair_servers()
                for srv, p in other_ports or []:
                    self.check_stop()
                    if okk(services.stall_test(h, p)):
                        opened.setdefault(srv.key, []).append(h)
                pending.append((item, entry, covered, st["detail"] or "не открывается"))
        finally:
            if proc:
                proc.stop()
        # 1.32.1: текущий сервер не открывает несколько адресов (или сам сайт), а другой открывает их все —
        # переключаемся на него целиком, а текущий уходит вниз списка на 6 часов. Так программа сама находит
        # рабочий сервер, даже если у сайта есть своё правило.
        by_key = {x.key: x for x in self.servers}
        best_key = max(opened, key=lambda k: len(opened[k]), default="")
        main_bad = any(h == host or h == site or h == "www." + site for h in fail_cur)
        if best_key and fail_cur and len(opened[best_key]) == len(fail_cur) and (len(fail_cur) >= 2 or main_bad) \
                and best_key in by_key:
            old = self.current
            if old and isinstance(old.result, dict):
                old.result["site_fail_until"] = time.time() + 6 * 3600
            try:
                self.connect(by_key[best_key])
                switched = by_key[best_key]
                for item, *_ in pending:
                    if item["host"] in opened[best_key]:
                        item.update(fix="switch", server=switched.name)
                        fixes += 1
                self.log(f"Починка сайта {site}: «{old.name if old else '?'}» не открывает {len(fail_cur)} адр., "
                         f"«{switched.name}» открывает все — переключился на него.")
            except Cancelled:
                raise
            except Exception as exc:
                self.log(f"Починка сайта {site}: переключиться не вышло ({exc}).")
        if not switched:
            done_entries: dict[str, dict] = {}  # одна запись на сайт: www.x и x чинятся одним правилом
            for item, entry, covered, why in pending:
                h = item["host"]
                if entry in done_entries:
                    item.update(done_entries[entry])
                    continue
                srv_key = next((k for k, hs in opened.items() if h in hs and k in by_key), "")
                if srv_key:
                    if covered:
                        item["works"] = "server"
                        item["server"] = by_key[srv_key].name
                        continue
                    srv = by_key[srv_key]
                    self._auto_add(entry, {"via": "server", "server": srv.key, "server_name": srv.name,
                                           "why": f"чинил «{site}»: через «{self.current.name if self.current else '?'}» {why}"})
                    item.update(fix="server", server=srv.name)
                    done_entries[entry] = {"fix": "server", "server": srv.name}
                    fixes += 1
                    continue
                if item["route"] != "direct":
                    # ни через один сервер не качается. Человек сам попросил починить — пробуем и без VPN
                    sd = services.stall_test(h, self._direct_http())
                    if okk(sd):
                        if covered:
                            item["works"] = "direct"
                            continue
                        self._add_to_list("direct_list", [entry])
                        item["fix"] = "direct"
                        done_entries[entry] = {"fix": "direct"}
                        fixes += 1
                        direct_fixes += 1
                        continue
                bad_others.append(h)
        zapret_note = ""
        if not fixes and bad_others and self.dpi_mode == "zapret":
            zapret_note = self._repair_try_without_zapret(bad_others[0])
        if direct_fixes:
            self.save()
            self.notify("settings")
            self.reconnect()
        broken = [x for x in out if x["state"] in (services.STALL_STALL, services.STALL_FAIL)]
        blocked = [x for x in out if x["state"] == "blocked"]
        hint = [x for x in out if x.get("works")]
        tried = len(other_ports or [])
        if switched:
            verdict = (f"Сервер «{switched.name}» открывает то, что не открывал прежний, — переключился на него "
                       "(прежний на 6 часов ниже в списке). Обнови страницу сайта.")
        elif zapret_note:
            verdict = zapret_note
        elif fixes:
            verdict = (f"Починил {fixes} из {len(broken)}: эти адреса теперь идут туда, где работают. Обнови страницу сайта."
                       + (" Те, что работают только без VPN, — в «Всегда напрямую»." if direct_fixes else ""))
        elif hint:
            x = hint[0]
            where = {"proxy": "через VPN", "direct": "напрямую"}.get(x["works"]) or f"через сервер «{x.get('server', '?')}»"
            verdict = (f"{x['host']} открывается {where}, но у него своё правило в «Маршрутах» — я его не меняю. "
                       "Поставь там «Авто» или нужный путь.")
        elif broken:
            verdict = (f"Не открывается ни одним путём: проверил текущий сервер, другие серверы ({tried}) и напрямую. "
                       "Скорее всего, сломан сам сайт или его закрыли для всех VPN — попробуй позже.")
        elif blocked:
            verdict = ("Все адреса качаются. Часть закрыта твоим правилом «Блокировать» — если сайт без них не работает, "
                       "убери правило в «Маршрутах».")
        elif not seen_site:
            verdict = ("Сам сайт работает. Открой его в браузере (с картинками и видео) и нажми кнопку ещё раз — "
                       "тогда программа увидит все адреса, которые он загружает.")
        else:
            verdict = "Все адреса сайта работают. Если что-то всё ещё не грузится, обнови страницу с очисткой кэша (Ctrl+F5)."
        self.log(f"Починка сайта {site}: проверено {len(out)}, исправлено {fixes}.")
        result = {"site": site, "hosts": [dict(x, detail=i18n.tr(x["detail"])) for x in out], "fixed": fixes,
                  "verdict": i18n.tr(verdict), "seen": seen_site}
        self.notify("repair", result=result)
        return result

    def _route_of(self, host: str) -> str:
        """Куда сейчас идёт адрес по журналу ядра (если он там есть)."""
        c = self.connections.get(host)
        return c["route"] if c else ""

    def _repair_try_without_zapret(self, h: str) -> str:
        """Ничего не открывает ни одним путём, а работает zapret: на минуту без него — вдруг мешает он.
        Мешает — zapret на 6 часов в сторону, ускорение — следующим способом (ByeDPI или WARP)."""
        strat = self._zapret_by_name(self.settings.get("zapret_strategy", ""))
        if not strat:
            return ""
        self.progress("Проверяю без Zapret")
        self.zapret.stop()
        try:
            st = services.stall_test(h, self.ports["health"])
        except Exception:
            st = {"state": services.STALL_FAIL}
        if st["state"] in (services.STALL_OK, services.STALL_SMALL):
            self._dpi_pause["zapret"] = time.time() + 6 * 3600
            self.log(f"Починка: без Zapret {h} открывается — Zapret мешает, ускорение переключаю на другой способ.")
            self._set_dpi_mode("")
            if self.dpi_fallback():
                self.start_dpi(verify=True, skip=("zapret",))
            return ("Мешал Zapret: без него сайт открывается. Zapret выключен на 6 часов, YouTube и Discord ускоряет "
                    "другой способ (если он есть). Обнови страницу сайта.")
        try:
            self._start_zapret(strat["name"])  # не он — возвращаем как было
        except (dpi.DpiError, RuntimeError, OSError):
            pass
        return ""

    def _repair_servers(self):
        """До пяти других серверов (сначала других стран) во временном ядре → ([(сервер, порт)], процесс)."""
        if not self.current or not self.proc.alive():
            return [], None
        exe = self.proc.exe
        cur_cc = countries.detect(self.current.name)[0]
        cands = [x for x in tester.ranked(self.servers, key=self._rank_key())
                 if x.key != self.current.key and x.supported and self.paths.exe_for(x) == exe and x.engine == "xray"]
        cands.sort(key=lambda x: countries.detect(x.name)[0] == cur_cc)
        cands = cands[:5]
        if not cands:
            return [], None
        ports = netutil.find_free_ports(len(cands), avoid=tester.RESERVED_PORTS)
        proc = XrayProcess(self.paths)
        try:
            proc.start(xray.build_test_config(cands, ports, None, self._version_for(exe)),
                       os.path.join(self.paths.data_dir, "repair_test.json"), wait_for=ports, exe=exe)
        except XrayError:
            return [], None
        return list(zip(cands, ports)), proc

    def _add_to_list(self, key: str, entries: list[str]) -> None:
        lines = [ln for ln in self.settings.get(key, "").splitlines() if ln.strip()]
        existing = {ln.strip().lower() for ln in lines}
        for e in entries:
            if e.lower() not in existing:
                lines.append(e)
                existing.add(e.lower())
        self.settings[key] = "\n".join(lines)
        # убираем из противоположных списков и своих маршрутов сайтов, чтобы правила не спорили
        for other in ("proxy_list", "direct_list", "block_list"):
            if other == key:
                continue
            kept = [ln for ln in self.settings.get(other, "").splitlines() if ln.strip().lower() not in existing]
            self.settings[other] = "\n".join(kept)
        routes = self.settings.get("routes") or {}
        for k in [k for k in routes if k.startswith("site:") and k[5:].lower() in existing]:
            routes.pop(k, None)

    def reset_site(self, host: str) -> list[str]:
        """Убирает свои правила для сайта — он снова идёт как по умолчанию."""
        removed = []
        for key, _ in routing.USER_LISTS:
            text, gone = routing.remove_host(self.settings.get(key, ""), host)
            self.settings[key] = text
            removed += gone
        routes = self.settings.get("routes") or {}
        for k in list(routes):
            if k.startswith("site:") and (k[5:] == host.lower() or
                                          routing.user_rule(host, {"proxy_list": k[5:]}) == "proxy"):
                routes.pop(k)
                removed.append(k[5:])
        if removed:
            self.save()
            self.log(f"Сброшены правила для {host}: {', '.join(removed)}.")
            self.notify("settings")
        return removed

    def reset_rules(self, key: str | None = None) -> None:
        keys = [key] if key else [k for k, _ in routing.USER_LISTS]
        for k in keys:
            self.settings[k] = ""
        if not key:  # «Сбросить все» — и свои маршруты сервисов и сайтов (свои прокси остаются)
            self.settings["routes"] = {}
        self.save()
        self.log("Свои правила сброшены." if not key else "Список правил очищен.")
        self.notify("settings")

    # ---------- свои маршруты: сервис или сайт → VPN, напрямую, обход замедления, другой сервер, свой прокси ----------

    LIST_TARGETS = {"proxy": "proxy_list", "direct": "direct_list", "block": "block_list"}

    def _check_target(self, target: str) -> dict | None:
        """Проверяет выбор маршрута. None — для auto/proxy/direct/block (они живут в списках), иначе запись routes."""
        if target in ("auto", *self.LIST_TARGETS):
            return None
        if target == "dpi":
            return {"via": "dpi"}
        if target.startswith("server:"):
            srv = self.find(target[7:])
            if not srv:
                raise RuntimeError("Сервер не найден — обнови подписку.")
            if not srv.supported:
                raise RuntimeError(f"Этот сервер не поддерживается: {srv.note}")
            return {"via": "server", "server": srv.key, "server_name": srv.name}
        if target.startswith("custom:"):
            if not self._proxy_by_id(target[7:]):
                raise RuntimeError("Прокси не найден.")
            return {"via": "custom", "proxy": target[7:]}
        if target == "warp":
            if not self.own_warp():
                raise RuntimeError("Сначала создай бесплатный WARP.")
            return {"via": "warp"}
        raise RuntimeError("Неизвестное действие.")

    @staticmethod
    def _route_value(spec: dict) -> str:
        via = spec.get("via")
        return {"server": f"server:{spec.get('server', '')}", "custom": f"custom:{spec.get('proxy', '')}"}.get(via, via)

    def _route_label(self, target: str) -> str:
        """Подпись выбора для журнала (без адресов и паролей)."""
        if target.startswith("server:"):
            srv = self.find(target[7:])
            return f"через сервер «{countries.detect(srv.name)[1] if srv else '?'}»"
        if target.startswith("custom:"):
            p = self._proxy_by_id(target[7:])
            return f"через прокси «{self._proxy_title(p) if p else '?'}»"
        return {"proxy": "всегда через VPN", "direct": "всегда напрямую", "block": "блокируется",
                "dpi": "напрямую с обходом замедления", "auto": "как по умолчанию",
                "warp": "через VPN и WARP"}.get(target, target)

    def _drop_route(self, key: str) -> bool:
        routes = self.settings.setdefault("routes", {})
        spec = routes.pop(key, None)
        return bool(spec and spec.get("via") == "dpi")

    def set_service_route(self, name: str, target: str) -> bool:
        """Как подключаться к сервису: auto — как по умолчанию, proxy — через VPN, direct — напрямую, block,
        dpi — напрямую с обходом замедления, server:<ключ> — через другой сервер, custom:<id> — через свой прокси.
        Возвращает True, если поменялись сайты обхода замедления (нужно перезапустить zapret)."""
        svc = next((x for x in services.SERVICES if x["name"] == name), None)
        if not svc:
            raise RuntimeError("Сервис не найден.")
        spec = self._check_target(target)
        for domain in svc["domains"]:
            for key, _ in routing.USER_LISTS:
                self.settings[key] = routing.remove_host(self.settings.get(key, ""), domain)[0]
        dpi_changed = self._drop_route(f"svc:{name}")
        if target in self.LIST_TARGETS:
            self._add_to_list(self.LIST_TARGETS[target], svc["domains"])
        elif spec:
            self.settings["routes"][f"svc:{name}"] = spec
            dpi_changed = dpi_changed or spec["via"] == "dpi"
        if (self.settings.get("multi_map") or {}).pop(name, None):
            self.log(f"Мультисервер: {name} больше не подбирается сам — выбран свой маршрут.")
        self.save()
        self.log(f"{name}: {self._route_label(target)}.")
        self.notify("settings")
        return dpi_changed

    @staticmethod
    def site_key(raw: str, main_domain: bool = False) -> str:
        """Адрес сайта от пользователя → запись для правил: домен (без www) или IP.
        main_domain=True — основной домен (music.yandex.ru → yandex.ru), как для сайтов из журнала соединений."""
        text = (raw or "").strip()
        if "://" in text:
            text = urlsplit(text).hostname or ""
        text = text.split("/", 1)[0].strip()
        try:
            item = routing.normalize_entry(text)
        except ValueError:
            item = None
        if not item or not (item[0] == "ip" and not item[1].startswith("geoip:") or item[1].startswith("domain:")):
            raise RuntimeError("Не похоже на адрес сайта. Пример: example.com.")
        value = item[1][7:] if item[0] == "domain" else item[1]
        return routing.site_entry(value) if main_domain else value

    def route_site(self, host: str, target: str, main_domain: bool = True) -> tuple[str, bool]:
        """Свой маршрут для сайта (варианты — как у сервисов). Возвращает (запись, поменялся ли обход замедления).
        Правило сайта действует и на поддомены, поэтому старые правила для них убираются — последнее слово за новым."""
        entry = self.site_key(host, main_domain)
        spec = {"via": target} if target in self.LIST_TARGETS else self._check_target(target)
        dpi_changed = self._clear_site(entry)
        if spec:
            self.settings["routes"][f"site:{entry}"] = spec
            dpi_changed = dpi_changed or spec["via"] == "dpi"
        self.save()
        self.log(f"{entry}: {self._route_label(target)}.")
        self.notify("settings")
        return entry, dpi_changed

    @staticmethod
    def _covers(entry: str, value: str) -> bool:
        """Правило для entry касается value: тот же сайт или его поддомен (IP — только точное совпадение)."""
        entry, value = entry.lower(), value.lower()
        return value == entry or (not routing.is_ip_entry(entry) and value.endswith("." + entry))

    def _clear_site(self, entry: str) -> bool:
        """Убирает правила для сайта и его поддоменов из списков и своих маршрутов. True — среди них был обход замедления."""
        for key, _ in routing.USER_LISTS:
            kept = []
            for line in (self.settings.get(key) or "").splitlines():
                try:
                    item = routing.normalize_entry(line)
                except ValueError:
                    item = None
                value = item[1][7:] if item and item[1].startswith("domain:") else (item[1] if item and item[0] == "ip" else "")
                if not (value and self._covers(entry, value)):
                    kept.append(line)
            self.settings[key] = "\n".join(kept)
        routes = self.settings.setdefault("routes", {})
        dpi = False
        for k in [k for k in routes if k.startswith("site:") and self._covers(entry, k[5:])]:
            spec = routes.pop(k)
            dpi = dpi or spec.get("via") == "dpi"
        return dpi

    def apply_routes(self, dpi_changed: bool = False) -> None:
        """Применить свои маршруты: если поменялись сайты обхода и работает zapret — перезапустить его."""
        if dpi_changed and self.dpi_mode == "zapret":
            self.start_dpi()
        if self.core_running:
            self.reconnect()

    def _route_domains(self, key: str) -> tuple[list[str], list[str]]:
        if key.startswith("svc:"):
            svc = next((x for x in services.SERVICES if x["name"] == key[4:]), None)
            return ([f"domain:{d}" for d in svc["domains"]], []) if svc else ([], [])
        if key.startswith("site:"):
            domains, ips, _ = routing.split_entries([key[5:]])
            return domains, ips
        return [], []

    def _route_target(self, spec: dict, main: Server | None, exe: str, dpi_route: dict | None) -> tuple[str, str]:
        """Куда на самом деле пойдёт маршрут сейчас: (тег outbound или вид, предупреждение для интерфейса)."""
        via = spec.get("via")
        if via in self.LIST_TARGETS:  # сайт: через VPN / напрямую / блок
            return via, ""
        if via == "dpi":
            if dpi_route and dpi_route.get("mode") == "byedpi":
                return "byedpi", ""
            if dpi_route and dpi_route.get("mode") == "warp":
                return "warpaccel", ""
            if dpi_route:
                return "direct", ""
            return "direct", "Обход замедления сейчас выключен — пока напрямую."
        if via == "server":
            srv = self.find(spec.get("server", ""))
            if not srv:
                return "proxy", "Этого сервера больше нет в подписке — пока через основной VPN."
            if main and srv.key == main.key:
                return "proxy", ""
            if not srv.supported:
                return "proxy", "Сервер не поддерживается — пока через основной VPN."
            if exe and self.paths.exe_for(srv) != exe:
                return "proxy", "Этому серверу нужно другое ядро — пока через основной VPN."
            return "server", ""
        if via == "custom":
            return ("custom", "") if self._proxy_by_id(spec.get("proxy", "")) else \
                ("proxy", "Прокси удалён — пока через основной VPN.")
        if via == "warp":
            if not self.own_warp():
                return "proxy", "WARP удалён — пока через основной VPN."
            if main is not None and main.key == warpauto.WARP_KEY:
                return "proxy", "Сейчас и так всё идёт через WARP."
            return "warp", ""
        return "", ""

    def _route_plan(self, main: Server, exe: str) -> list[dict]:
        """Свои маршруты для конфига ядра: [{"tag", "domains", "ips", "early", "server"/"proxy"…}].
        Сайты идут раньше своих списков и сервисов, и более точный адрес — раньше общего (music.example.org
        раньше example.org), поэтому правило для поддомена не перебивается правилом для всего сайта."""
        routes = self.settings.get("routes") or {}
        dpi_route = self._dpi_route()
        plan, pins, customs = [], {}, {}
        warp_ob = None

        def order(k: str):
            if not k.startswith("site:"):
                return (2, 0)
            v = k[5:]
            if routing.is_ip_entry(v):
                return (1, -int(v.split("/", 1)[1]) if "/" in v else -128)
            return (0, -v.count("."))

        items = [(k, routes[k], None) for k in sorted(routes, key=order)]
        if not self._apps_off:
            own = self.settings.get("app_routes") or {}
            items += [(f"app:{n}", spec, n) for n, spec in sorted(own.items())]
            # Discord целиком через VPN (с голосом — UDP видно только в режиме TUN), если ты не задал ему свой маршрут
            if self.settings.get("discord_via_vpn", True) and self.settings.get("tun_enabled") \
                    and not any(n.lower().startswith("discord") for n in own):
                items.append(("app:Discord", {"via": "proxy"}, "Discord"))
        for key, spec, app in items:
            if app:
                domains, ips = [], []
                entry: dict = {"process": apps.rule_process(app), "app": True}
            else:
                domains, ips = self._route_domains(key)
                if not domains and not ips:
                    continue
                entry = {"domains": domains, "ips": ips, "early": key.startswith("site:")}
            kind, _ = self._route_target(spec, main, exe, dpi_route)
            if kind == "server":
                srv = self.find(spec["server"])
                entry.update(tag=pins.setdefault(srv.key, f"pin{len(pins)}"), server=srv, mask=self._use_mask(srv))
            elif kind == "warp":
                ob = warp_ob if warp_ob is not None else self.warp_route_outbound()
                warp_ob = ob
                if not ob:
                    continue
                entry.update(tag="warp", warp=ob, block_udp="443")  # QUIC поверх WARP поверх VPN — медленно, пусть TCP
            elif kind == "custom":
                p = self._proxy_by_id(spec["proxy"])
                entry.update(tag=customs.setdefault(p["id"], f"custom{len(customs)}"), proxy=p,
                             block_udp="" if p.get("type") == "http" else "443")  # HTTP-прокси UDP не умеет вовсе
            elif kind in ("proxy", "direct", "byedpi", "warpaccel", "block"):
                entry["tag"] = kind
            else:
                continue
            plan.append(entry)
        plan += self._auto_plan(main, exe, pins)
        return plan

    def _manual_services(self) -> set[str]:
        """Сервисы, для которых пользователь сам выбрал маршрут, — автоматика их не трогает."""
        s = self.settings
        names = {k[4:] for k in (s.get("routes") or {}) if k.startswith("svc:")}
        names |= {x["name"] for x in services.SERVICES if routing.user_rule(x["domains"][0], s)}
        return names

    def routes_state(self) -> dict:
        """Свои маршруты для интерфейса: выбор у сервисов и список сайтов."""
        s = self.settings
        main = self.current if self.connected else None
        exe = self.proc.exe if self.connected else ""
        dpi_route = self._dpi_route()
        svc, sites = {}, []
        # простые выборы (через VPN / напрямую / блок) лежат в списках — показываем обычные домены и IP из них
        listed: list[dict] = []
        seen: set[str] = set()
        for list_key, tag in routing.USER_LISTS:
            for line in (s.get(list_key) or "").splitlines():
                try:
                    item = routing.normalize_entry(line)
                except ValueError:
                    continue
                if not item or not (item[1].startswith("domain:") or item[0] == "ip" and not item[1].startswith("geoip:")):
                    continue
                site = item[1][7:] if item[0] == "domain" else item[1]
                if site.lower() not in seen:
                    seen.add(site.lower())
                    listed.append({"site": site, "value": tag, "warn": "", "list": True})
        for key, spec in (s.get("routes") or {}).items():
            _, warn = self._route_target(spec, main, exe, dpi_route)
            item = {"value": self._route_value(spec), "warn": i18n.tr(warn)}
            if key.startswith("svc:"):
                svc[key[4:]] = item
            else:
                sites.append(dict(item, site=key[5:]))
        own = {x["site"].lower() for x in sites}
        sites += [x for x in listed if x["site"].lower() not in own]
        return {"services": svc, "sites": sites[:300], "sites_total": len(sites),
                "proxies": [self._proxy_public(p) for p in s.get("proxies") or []]}

    # ---------- свои прокси ----------

    def _proxy_title(self, p: dict) -> str:
        """Имя прокси для журнала: своё название или номер — адрес и логин в журнал не пишем."""
        items = self.settings.get("proxies") or []
        return p.get("name") or f"№{next((i for i, x in enumerate(items) if x is p), len(items)) + 1}"

    def _proxy_public(self, p: dict) -> dict:
        out = proxies.public(p)
        if out["check"].get("error"):
            out["check"]["error"] = i18n.tr(out["check"]["error"])
        out["used"] = [k.split(":", 1)[1] for k, r in (self.settings.get("routes") or {}).items()
                       if r.get("via") == "custom" and r.get("proxy") == p["id"]]
        out["used"] += [n for n, r in (self.settings.get("app_routes") or {}).items()
                        if r.get("via") == "custom" and r.get("proxy") == p["id"]]
        return out

    def _proxy_by_id(self, pid: str) -> dict | None:
        return next((p for p in self.settings.get("proxies") or [] if p.get("id") == pid), None)

    def add_proxy(self, raw: str, name: str = "", kind: str = "auto", chain: bool = True) -> dict:
        items = self.settings.setdefault("proxies", [])
        if len(items) >= proxies.MAX:
            raise RuntimeError("Слишком много своих прокси — удали ненужные.")
        try:
            p = proxies.parse(raw, kind)
        except proxies.ProxyError as exc:
            raise RuntimeError(str(exc)) from exc
        same = next((x for x in items if (x["host"], x["port"], x.get("user", "")) == (p["host"], p["port"], p["user"])),
                    None)
        if same:
            raise RuntimeError(f"Такой прокси уже есть: «{self._proxy_title(same)}».")
        p.update(id=secrets.token_hex(3), name=" ".join(str(name or "").split())[:60], chain=bool(chain), check={})
        items.append(p)
        self.save()
        self.log(f"Добавлен свой прокси «{self._proxy_title(p)}».")
        self.notify("settings")
        return self._proxy_public(p)

    def update_proxy(self, pid: str, name: str | None = None, chain: bool | None = None) -> bool:
        """Переименовать прокси или включить/выключить «через VPN». True — надо переподключиться."""
        p = self._proxy_by_id(pid)
        if not p:
            raise RuntimeError("Прокси не найден.")
        changed = False
        if name is not None:
            p["name"] = " ".join(str(name).split())[:60]
        if chain is not None and bool(chain) != bool(p.get("chain", True)):
            p["chain"] = bool(chain)
            p["check"] = {}
            changed = True
        self.save()
        self.notify("settings")
        return changed and self._proxy_in_use(pid)

    def _proxy_in_use(self, pid: str) -> bool:
        return any(r.get("via") == "custom" and r.get("proxy") == pid
                   for r in [*(self.settings.get("routes") or {}).values(), *(self.settings.get("app_routes") or {}).values()])

    # ---------- приложения ----------

    def apps_scan(self) -> list[dict]:
        """Какие приложения сейчас ходят в сеть (для списка «Добавить приложение»)."""
        self._apps_running = apps.running(self._apps_lister)
        return self._apps_running

    _apps_lister = None  # подмена в самопроверке
    _apps_running: list = []

    def set_app_route(self, name: str, target: str, path: str = "") -> str:
        """Свой маршрут приложения: proxy / direct / block / dpi / server:… / custom:… ; auto — убрать."""
        n = apps.clean_name(name)
        if not n:
            raise RuntimeError("Не похоже на имя программы. Пример: Discord или C:/Games/game.exe.")
        routes = self.settings.setdefault("app_routes", {})
        if target == "auto":
            routes.pop(n, None)
        else:
            spec = {"via": target} if target in self.LIST_TARGETS else self._check_target(target)
            p = apps.preset_for(n)
            spec["title"] = p["title"] if p else n
            routes[n] = spec
        self.save()
        self.log(f"Приложение {n}: {self._route_label(target)}.")
        self.notify("settings")
        return n

    def apps_state(self) -> dict:
        s = self.settings
        main = self.current if self.connected else None
        exe = self.proc.exe if self.connected else ""
        dpi_route = self._dpi_route()
        tun_on = bool(s.get("tun_enabled"))
        engine = self.tun_active or (s.get("tun_engine_auto") if tun_on else "")
        items = []
        for name, spec in sorted((s.get("app_routes") or {}).items(), key=lambda kv: kv[1].get("title", kv[0]).lower()):
            _, warn = self._route_target(spec, main, exe, dpi_route)
            p = apps.preset_for(name)
            if not warn and self._apps_off:
                warn = "Ядро не поддерживает маршруты приложений — обнови ядро на странице «Обновления»."
            if not warn and p and p.get("needs_tun") and not tun_on and spec.get("via") != "dpi":
                warn = "Это приложение не слушается системного прокси: маршрут сработает, только когда включён режим TUN."
            if not warn and engine in ("singbox", "tun2proxy") and spec.get("via") not in ("direct", "block", "proxy"):
                warn = "С этим движком TUN для приложений работают только «напрямую», «через VPN» и «блок»."
            items.append({"name": name, "title": spec.get("title") or name, "value": self._route_value(spec),
                          "warn": i18n.tr(warn), "preset": bool(p and p.get("urls")),
                          "voice": bool(p and p.get("voice_udp"))})
        chosen = {x["name"] for x in items}
        running = []
        for a in self._apps_running:
            if a["name"] in chosen:
                continue
            p = apps.preset_for(a["name"])
            running.append({"name": a["name"], "title": p["title"] if p else a["name"], "conns": a["conns"],
                            "torrent": bool(p and p.get("torrent"))})
        return {"items": items, "running": running[:20], "supported": apps.IS_WINDOWS or self._apps_lister is not None,
                "off": self._apps_off, "tun": tun_on, "torrent": s.get("torrent_route", "direct"),
                "presets": [{"name": p["process"][0], "title": p["title"]} for p in apps.PRESETS]}

    def pick_app(self, name: str) -> dict:
        """«Подобрать» для известного приложения: проверяет его адреса напрямую, с обходом, через VPN и другие
        серверы и ставит лучший путь. Напрямую лучше всего (быстрее), если там всё работает."""
        n = apps.clean_name(name)
        p = apps.preset_for(n)
        if not p or not p.get("urls"):
            raise RuntimeError("Для этого приложения подбор не умеет — выбери путь сам.")
        self.progress(f"Подбираю путь для {p['title']}")
        good = lambda r: bool(r) and r["state"] in (services.OK, services.SLOW)  # noqa: E731

        def works(port) -> bool:
            for url in p["urls"]:
                self.check_stop()
                if not good(services.check_url(url, port, region_sensitive=True, timeout=8)):
                    return False
            return True
        tried, choice = [], ""
        if works(self._direct_http()):
            choice = "direct"
            tried.append("напрямую — работает")
        else:
            tried.append("напрямую — не работает")
            if self.connected and works(self.ports["health"]):
                choice = "proxy"
                tried.append("через VPN — работает")
            elif self.connected:
                tried.append("через VPN — не работает")
                ports, proc = self._repair_servers()
                try:
                    for srv, port in ports:
                        if works(port):
                            choice = f"server:{srv.key}"
                            tried.append(f"через «{srv.name}» — работает")
                            break
                finally:
                    if proc:
                        proc.stop()
        if not choice:
            choice = "proxy" if self.connected else "direct"
            verdict = "Рабочего пути не нашлось. Поставил «через VPN» — проверь, включён ли VPN и режим TUN."
        else:
            verdict = f"{p['title']}: {self._route_label(choice)}."
        self.set_app_route(n, choice)
        if p.get("needs_tun") and not self.settings.get("tun_enabled") and choice not in ("direct", "dpi"):
            verdict += " Это приложение не слушается системного прокси — включи режим TUN, чтобы маршрут сработал."
        if p.get("voice_udp") and choice not in ("direct", "dpi"):
            verdict += " Голос Discord идёт по UDP: через VPN он работает только в режиме TUN."
        self.log(f"Подбор для {p['title']}: " + "; ".join(tried) + ".")
        result = {"name": n, "choice": choice, "verdict": i18n.tr(verdict), "tried": [i18n.tr(x) for x in tried]}
        self.notify("summary", text=verdict)
        return result

    def remove_proxy(self, pid: str) -> bool:
        """Удаляет прокси. Сервисы и сайты, которые шли через него, возвращаются к «как по умолчанию»."""
        p = self._proxy_by_id(pid)
        if not p:
            return False
        title = self._proxy_title(p)
        self.settings["proxies"] = [x for x in self.settings["proxies"] if x is not p]
        routes = self.settings.get("routes") or {}
        used = [k for k, r in routes.items() if r.get("via") == "custom" and r.get("proxy") == pid]
        for k in used:
            routes.pop(k, None)
        app_routes = self.settings.get("app_routes") or {}
        for n in [n for n, r in app_routes.items() if r.get("via") == "custom" and r.get("proxy") == pid]:
            app_routes.pop(n, None)
            used.append(f"app:{n}")
        self.save()
        self.log(f"Свой прокси «{title}» удалён."
                 + (f" Как по умолчанию снова: {', '.join(k.split(':', 1)[1] for k in used)}." if used else ""))
        self.notify("settings")
        return bool(used)

    def check_proxy(self, pid: str) -> dict:
        """Проверка своего прокси: под каким IP и страной видят сайты и открывается ли TikTok.
        Если тип не был указан явно и SOCKS5 не подошёл — пробует HTTP и запоминает рабочий тип."""
        p = self._proxy_by_id(pid)
        if not p:
            raise RuntimeError("Прокси не найден.")
        title = self._proxy_title(p)
        self.progress(f"Проверяю прокси «{title}»")
        main = self.current if self.connected else None
        if main is None and p.get("chain", True):
            last = self.find(self.settings.get("last_server_key", ""))
            main = last if last and last.supported else None
        exe = self.paths.exe_for(main) if main else self.paths.xray
        if not os.path.isfile(exe):
            self._need_xray()
        kinds = [p["type"]] + ([] if p.get("type_known") else [k for k in proxies.TYPES if k != p["type"]])
        result: dict = {}
        for kind in kinds:
            self.check_stop()
            trial = dict(p, type=kind)
            port = netutil.find_free_ports(1, avoid=tester.RESERVED_PORTS)[0]
            proc = XrayProcess(self.paths)
            try:
                cfg = xray.build_proxy_test_config(trial, port, main, self._use_mask(main) if main else False,
                                                   self._version_for(exe))
                proc.start(cfg, self.paths.test_config, wait_for=[port], exe=exe)
                info = services.exit_info(port)
                result = {"ok": bool(info.get("ip")), "ip": info.get("ip", ""), "loc": info.get("loc", ""),
                          "error": info.get("error", "") if not info.get("ip") else "",
                          "at": time.time(), "chain": bool(main is not None and p.get("chain", True))}
                if result["ok"]:
                    tiktok = next((x for x in services.SERVICES if x["name"] == "TikTok"), None)
                    if tiktok:
                        r = services.check_service(tiktok, port)
                        result["tiktok"] = r.get("state", "")
            except XrayError as exc:
                result = {"ok": False, "ip": "", "loc": "", "error": str(exc), "at": time.time()}
            finally:
                proc.stop()
            if result.get("ok"):
                if kind != p["type"]:
                    self.log(f"Прокси «{title}» работает как {'HTTP' if kind == 'http' else 'SOCKS5'} — запомнил.")
                p["type"] = kind
                p["type_known"] = True
                break
        p["check"] = result
        self.save()
        if result.get("ok"):
            cc = result["loc"] or "?"
            self.log(f"Прокси «{title}»: работает, страна {cc}.")
            if self._proxy_in_use(pid) and self.connected and kinds[0] != p["type"]:
                self.reconnect()
        else:
            self.log(f"Прокси «{title}» не отвечает: {result.get('error') or 'нет ответа'}.")
        self.notify("settings")
        return self._proxy_public(p)

    # kill switch: VPN сломался — всё, что должно идти через VPN, никуда не идёт (а не напрямую), пока он не заработает
    KILL = Server(name="Защита: VPN не работает", protocol="blackhole", outbound={"protocol": "blackhole", "settings": {}})
    # «Без VPN» с ByeDPI или WARP: ядро без сервера — всё напрямую, YouTube и Discord — через ByeDPI или WARP
    ACCEL = Server(name="Без VPN: ускорение YouTube и Discord", protocol="direct",
                   outbound={"protocol": "freedom", "settings": {}})

    # «Автоматика»: выключатели, которые не требуют переподключения
    AUTO_FLAGS = ("auto_routes", "auto_stall", "auto_ask_direct", "cert_watch", "failover", "sub_alerts", "hotkey_enabled", "kill_switch",
                  "net_profiles", "app_update", "smart_notices", "fp_auto", "data_watch", "net_memory",
                  "awg_auto_engine", "dpi_bg_pick")

    def _admin_task_migrate(self) -> None:
        """1.39.3: «Не спрашивать разрешение Windows каждый раз» включаем всем один раз (просили: окно Windows —
        один раз, а не при каждом zapret и TUN). Помощник ставится при ближайшем запросе прав — тем же окном."""
        s = self.settings
        if s.get("admin_task_v2"):
            return
        s["admin_task_v2"] = True
        if not s.get("admin_task"):
            s["admin_task"] = True
            self.log("Разрешение Windows: теперь программа спросит его один раз и запомнит (выключить — «Функции» → "
                     "«Не спрашивать разрешение Windows каждый раз»).")
        self.save()

    def admin_prepare(self) -> str:
        """1.39.3: «один раз — при проверке»: если разрешение Windows ещё понадобится, спросить его сейчас (одно окно)
        и сразу поставить помощника, чтобы дальше zapret, TUN и AmneziaWG включались без окна. → что сделано."""
        if not elevated.IS_WINDOWS or not self.settings.get("admin_task"):
            return "skip"
        state = self.admin.task_state()
        if state == "ready":
            return "ready"
        self.progress("Разрешение Windows: нажми «Да» в окне Windows — один раз")
        self.admin.ensure()
        if self.admin.task_state() != "ready" and not self.admin.install_now():
            return "fail"
        return "installed"

    def _routing_migrate(self) -> None:
        """Раньше по умолчанию был «Умный» режим: через VPN только заблокированное. Из-за него сайт открывался,
        а видео и картинки с зарубежных серверов (их провайдер тормозит, но не блокирует) — нет. Один раз
        переводим на «всё через VPN, российское напрямую»; вернуть экономный режим можно на главной."""
        s = self.settings
        if s.get("routing_v2"):
            return
        s["routing_v2"] = True
        if s.get("mode") == "smart":
            s["mode"] = "vpn"
            s["ru_direct"] = True
            self.log("Маршрутизация: теперь через VPN идёт всё, кроме российских сайтов, — так сайты работают целиком "
                     "(видео, картинки). Вернуть экономный режим можно на главной.")
        self.save()

    def _ads_removed(self) -> None:
        """1.31: блокировки рекламы больше нет — убрать её файлы от прошлых версий (настройки рекламы
        просто не читаются: их нет в settings.DEFAULTS)."""
        for path in (os.path.join(self.paths.bin_dir, "adblock.dat"), os.path.join(self.paths.data_dir, "adblock")):
            try:
                if os.path.isdir(path):
                    import shutil
                    shutil.rmtree(path, ignore_errors=True)
                elif os.path.isfile(path):
                    os.remove(path)
            except OSError:
                pass

    # ---------- обновления ----------

    def update_xray(self) -> None:
        self._apps_off = False  # новое ядро могло научиться правилам по процессам
        self.progress("Скачиваю ядро Xray")
        if self.core_running:
            # работающий xray.exe заменить нельзя: качаем (через VPN, если он включён), затем на секунду отключаемся.
            # Замена — под _conn_lock: если человек в это время подключается или отключается, он подождёт секунду
            self._fetch_any(lambda p: xray.download_xray(self.paths, proxy_port=p, install=False), "Ядро Xray")
            with self._conn_lock:
                if self.connected and self.current:
                    server = self.current
                    self.disconnect(quiet=True)
                    try:
                        xray.install_pending_xray(self.paths)
                    finally:
                        self.connect(server)
                else:  # пока качали, VPN выключили — просто ставим
                    xray.install_pending_xray(self.paths)
        else:
            # ставим уже после скачивания: временное ядро (обход блокировки) держит файл, пока работает
            self._fetch_any(lambda p: xray.download_xray(self.paths, proxy_port=p, install=False), "Ядро Xray")
            xray.install_pending_xray(self.paths)
        self.xray_ver = xray.xray_version(self.paths)
        self.log(f"Ядро Xray обновлено: версия {self.xray_ver or '?'}.")
        self._check_files()
        self.notify("status")

    def update_geo(self, apply: bool = True) -> None:
        """apply=False — только скачать: новые списки начнут работать при следующем подключении,
        текущее соединение не прерывается (так обновляется автоматически)."""
        self.progress("Скачиваю списки заблокированных сайтов")
        try:
            self._fetch_any(lambda p: xray.download_geo(self.paths, proxy_port=p), "Списки сайтов")
        except PermissionError:
            with self._conn_lock:  # см. update_xray: замена файлов, которые держит ядро, — по очереди с подключением
                server = self.current if self.connected else None
                self.disconnect(quiet=True)
                xray.download_geo(self.paths)
                if server:
                    self.connect(server)
        self.settings["last_geo_check"] = time.time()
        self.save()
        self.resolve("geo_old")
        if self.connected and not apply:
            self.log("Списки заблокированных сайтов обновлены — начнут работать при следующем подключении.")
        else:
            self.log("Списки заблокированных сайтов обновлены (runetfreedom).")
            if self.core_running:
                self.reconnect()
        self.notify("status")

    def update_all(self) -> None:
        errors = []
        for title, func in (("Серверы", self.update_subscription if self.settings["subscriptions"] else None),
                            ("Списки сайтов", self.update_geo), ("Ядро Xray", self.update_xray)):
            if func is None:
                continue
            try:
                func()
            except Exception as exc:
                errors.append(f"{title}: {exc}")
                self.log(f"{title}: не удалось обновить — {exc}")
        text = "Всё обновлено." if not errors else "Обновлено с ошибками: " + "; ".join(errors)
        self.notify("summary", text=text)

    # ---------- автонастройка и автопилот ----------

    QUICK_START_HOURS = 24  # «быстрый старт» берёт сервер, который работал не раньше этого

    def _quick_start(self) -> None:
        """1.32: автонастройка сначала сразу включает лучший сервер из прошлых проверок (если VPN выключен или
        «жёлтый») — ещё до обновления подписок и проверки всех. Потом всё проверяется, и если найдётся лучше —
        программа переключится. Человек сам что-то включил — ничего не трогаем."""
        if not self.paths.xray_exists() or self.awg_active or self.method() not in ("auto", "server"):
            return
        if self.connected and not self.live.get("weak"):
            return
        now = time.time()
        fresh = [x for x in self.ranked_pool() if now - float((x.result or {}).get("tested_at") or 0) < self.QUICK_START_HOURS * 3600]
        if not fresh or (self.connected and self.current and self.current.key == fresh[0].key):
            return
        best = fresh[0]
        n0 = self._user_conn_n

        def go():
            if self._user_conn_n > n0:
                return
            self.log(f"Автонастройка: сразу включаю «{best.name}» — лучший по прошлой проверке; остальные проверю после.")
            self.connect(best)

        self.run_task(f"Подключаю {best.name}", go, lane="conn")

    def auto_setup(self) -> None:
        steps = []
        self._quick_start()
        if not self.paths.xray_exists():
            self.update_xray()
        age = self.paths.geo_age_days()
        if age is None or age > 7:
            try:
                self.update_geo()
            except Exception as exc:
                self.log(f"Списки сайтов не скачались ({netutil.human_error(exc)}), использую встроенные.")
        if self.settings["subscriptions"]:
            try:
                self.update_subscription()
            except Exception as exc:
                if not self.servers:
                    raise
                self.log(f"Подписки не обновились ({exc}), беру сохранённый список.")
        elif not self.servers:
            raise RuntimeError("Сначала добавь подписку — кнопка «Добавить подписку» на главной.")
        self.check_stop()
        n0 = self._user_conn_n  # что человек сам включит во время автонастройки — то и останется
        scope = self.auto_scope()
        mine = [x for x in self.servers if x.sub_id == scope] if scope else list(self.servers)
        # сначала — те, что работали в прошлый раз (быстрые вперёд): первый ответивший сразу включается
        good = {s.key: i for i, s in enumerate(tester.ranked(mine, key=self._rank_key()))}
        mine.sort(key=lambda x: good.get(x.key, len(good)))
        working = self.test_all(mine, early=True)
        if scope and not working:
            # в выбранной подписке ничего не работает — без VPN не оставляем: проверяем остальные
            self.log(f"Автонастройка: в подписке «{self._sub_name(scope)}» ни один сервер не отвечает — проверяю остальные.")
            working = self.test_all([x for x in self.servers if x.sub_id != scope], early=True)
        if not working:
            raise RuntimeError("Ни один сервер не отвечает. Проверь интернет или обнови подписку.")
        try:
            self.speed_top(3)
        except Cancelled:
            raise
        except Exception as exc:
            self.log(f"Замер скорости не удался: {exc}")
        self.check_stop()
        user_chose = self._user_conn_n > n0 and (self.connected or bool(self.awg_active))
        if self.method() != "auto" and not user_chose:
            # «Автонастройка» — это «Авто»: лучший обычный сервер и автопереход при сбое. Без этого после
            # нажатия WARP или AmneziaWG (способ «AmneziaWG») выбирать было не из чего: «Не удалось выбрать сервер»
            self.log(f"Автонастройка: способ «{self.METHODS[self.method()]}» → «Авто».")
            self.set_method("auto")
        best = self.best()
        if not best and self.settings.get("engine_pick", "auto") != "auto":
            self.log(f"Автонастройка: у движка «{self.ENGINE_NAMES.get(self.settings.get('engine_pick'), '?')}» "
                     "нет рабочих серверов — беру все.")
            self.settings["engine_pick"] = "auto"
            self.save()
            best = self.best()
        if not best and not user_chose:
            raise RuntimeError("Не удалось выбрать сервер: рабочие есть только среди AmneziaWG и экспериментов. "
                               "Включи AmneziaWG кнопкой «Способ → AmneziaWG».")
        if user_chose:
            mine_now = self.current.name if self.connected and self.current else "AmneziaWG"
            self.log(f"Автонастройка: ты сам выбрал «{mine_now}» — оставляю его (по проверке лучший — «{best.name}»)."
                     if best else f"Автонастройка: ты сам выбрал «{mine_now}» — оставляю его.")
            steps.append(f"сервер: {mine_now} (твой выбор)")
            best = self.current if self.connected and self.current else best
        else:
            with self._conn_lock:  # ранний сервер мог ещё подключаться — дожидаемся и переключаем на лучший
                same = self.connected and self.current is not None and self.current.key == best.key
            if not same:
                self.connect(best)
            steps.append(f"сервер: {best.name}")
        r = (best.result if best else None) or {}
        if r.get("ping_ms") is not None:
            steps.append(f"пинг {r['ping_ms']} мс")
        if r.get("speed_mbps"):
            steps.append(f"скорость {r['speed_mbps']} Мбит/с")
        self.check_stop()
        self.direct_ping()
        results = self.check_services()
        changes = self.autofix(results)
        if changes:
            results = self.check_services()
            steps.append("поправлены маршруты: " + ", ".join(changes))
        bad = self._bad_services(results)
        if bad and self.settings.get("mode") == "smart" and not user_chose:
            # «Экономия» пускает через VPN только то, что в списках блокировок: Telegram и часть сайтов режут
            # по адресам — в ней они не работают. Автонастройка ставит надёжный режим и проверяет ещё раз.
            names = ", ".join(bad)
            self.log(f"Автонастройка: в «Экономии» не открываются {names} — ставлю «Всё через VPN, российское напрямую».")
            self.settings["mode"] = "vpn"
            self.settings["ru_direct"] = True
            self.save()
            self.reconnect(urgent=True)
            results = self.check_services()
            bad = self._bad_services(results)
            steps.append("маршрутизация: всё через VPN, российское напрямую")
        if not self.settings.get("auto_routes", True):
            self.settings["auto_routes"] = True  # новые сайты сами пробуются через VPN или другой сервер
            self.save()
            steps.append("включён автоподбор для сайтов")
        steps.append("все сервисы работают" if not bad else "не открываются: " + ", ".join(bad))
        if self.settings.get("dpi_bg_pick", True):
            self._dpi_pick_later()  # стратегии zapret и ByeDPI — в фоне, автонастройка их не ждёт
        else:
            dpi_step = self._auto_setup_dpi()
            if dpi_step:
                steps.append(dpi_step)
        text = "Автонастройка готова — " + "; ".join(steps) + "."
        self.log(text)
        self.notify("summary", text=text)

    @staticmethod
    def _bad_services(results: dict) -> list[str]:
        return [n for n, x in results.items() if x.get("current", {}).get("state") in (services.BLOCKED, services.REGION)]

    def _dpi_pick_later(self) -> None:
        """Подбор обхода замедлений — отдельной фоновой задачей сразу после автонастройки (когда очередь
        освободится). Нужен только если стратегий ещё нет или обход не запущен."""
        if not self.dpi_supported:
            return
        s = self.settings
        need = (s.get("zapret_enabled") and not s.get("zapret_strategy")) or \
            (s.get("byedpi_role") != "off" and not s.get("byedpi_strategy")) or \
            (not self.dpi_mode and (s.get("zapret_strategy") or s.get("byedpi_strategy")
                                    or self.dpi_main() == "warp"))
        if not need:
            return

        def waiter():
            for _ in range(600):  # до 10 минут ждём, пока освободится очередь фоновых задач
                if self._closing:
                    return
                if not self.bg_busy() and self.run_task("Подбираю обход замедлений (в фоне)", self._dpi_pick_bg):
                    return
                time.sleep(1)

        threading.Thread(target=waiter, daemon=True).start()

    def _dpi_pick_bg(self) -> None:
        done = self._auto_setup_dpi()
        if done:
            self.log(f"Обход замедлений подобран в фоне: {done}.")

    # ---------- обход замедлений: zapret и ByeDPI ----------

    def dpi_domains(self) -> list[str]:
        s = self.settings
        out: list[str] = []
        if s.get("dpi_youtube", True):
            out += dpi.YOUTUBE_DOMAINS
        if s.get("dpi_discord", True) and not self._discord_via_vpn():
            out += dpi.DISCORD_DOMAINS
        if s.get("dpi_steam", False):
            out += dpi.STEAM_DOMAINS
        out += [ln.strip() for ln in (s.get("dpi_custom") or "").splitlines() if ln.strip() and not ln.startswith("#")]
        # сервисы и сайты, для которых выбрано «напрямую с обходом замедления»
        for key, spec in (s.get("routes") or {}).items():
            if spec.get("via") == "dpi":
                out += [d[7:] for d in self._route_domains(key)[0] if d.startswith("domain:")]
        return list(dict.fromkeys(out))

    def _discord_via_vpn(self) -> bool:
        """VPN включён — Discord идёт через него, а не через zapret/ByeDPI: у многих провайдеров обход
        замедлений чинит текст Discord, но не голос. В режиме TUN через VPN идёт и голос (правило для
        процесса Discord в _route_plan). Выключается настройкой discord_via_vpn."""
        return bool(self.settings.get("discord_via_vpn", True)) and (self.connected or self._vpn_wanted)

    def _dpi_targets(self) -> tuple[str, ...]:
        s = self.settings
        t = tuple(x for x, key in (("youtube", "dpi_youtube"), ("discord", "dpi_discord")) if s.get(key, True))
        return t or ("youtube",)

    def _dpi_route(self) -> dict | None:
        """Как ядру вести сайты обхода: напрямую (их чинит zapret), через локальный прокси ByeDPI или через WARP."""
        if self.dpi_mode == "zapret":
            return {"mode": "direct", "domains": self.dpi_domains()}
        if self.dpi_mode == "byedpi" and self.byedpi.port:
            return {"mode": "byedpi", "port": self.byedpi.port, "domains": self.dpi_domains()}
        if self.dpi_mode == "warp" and self._warp_accel_ob:
            return {"mode": "warp", "outbound": self._warp_accel_ob, "domains": self.dpi_domains()}
        return None

    # ---------- 1.35: чужой обход замедлений и другие VPN ----------

    CONFLICTS_TTL = 120  # с: свежесть последней проверки (её зовут перед запуском zapret)

    def conflicts_check(self, force: bool = False) -> dict:
        """Ищет чужой zapret / GoodbyeDPI и включённые адаптеры других VPN; показывает или убирает «!»."""
        now = time.time()
        last = getattr(self, "_conflicts", None)
        if last and not force and now - last.get("at", 0) < self.CONFLICTS_TTL:
            return last
        own = [self.paths.bin_dir]
        own_pids, unknown = [], False
        if self.zapret.running_name:  # свой zapret идёт через помощника — его номер процесса знает только помощник
            st = self.admin.status(dpi.ZapretRunner.NAME)
            if st.get("pid"):
                own_pids.append(int(st["pid"]))
            else:
                unknown = True
        res = dict(conflicts.scan(own, own_pids, unknown), at=now)
        if res["dpi"] and self._foreign_auto_stop(res):
            res = dict(conflicts.scan(own, own_pids, unknown), at=time.time())
        res["adapters"] = [] if self.awg_active else conflicts.vpn_adapters()
        self._conflicts = res
        if res["dpi"]:
            names = ", ".join(res["dpi"])
            what = []  # 1.35.1: что именно найдено — чтобы было видно, откуда это
            if res.get("services"):
                what.append("служба Windows " + ", ".join(f"«{x}»" for x in res["services"]))
            if res.get("dpi_pids"):
                what.append(f"процессов не из папки программы: {len(res['dpi_pids'])}")
            self.problem("foreign_dpi", f"Работает чужой обход замедлений: {names}",
                         "Два обхода сразу (свой Zapret программы и чужой) портят друг другу пакеты: YouTube и Discord "
                         "то открываются, то нет." + (f" Найдено: {'; '.join(what)}." if what else ""), where="Ускорение",
                         fix="Нажми «Остановить» — программа остановит его (службу переведёт на ручной запуск, "
                             "вернуть можно в её программе).", action="conflicts_stop")
        else:
            self.resolve("foreign_dpi")
        takers = sorted(set(res["vpn"]) & set(conflicts.DNS_TAKERS.values()))
        if takers and self.tun_active and not self.settings.get("tun_compat"):
            # 1.39: Twingate, Tailscale и т.п. держат свой DNS — в TUN с защитой от утечек он не отвечает
            who = ", ".join(takers)
            self.problem("other_vpn", f"Включён {who}: в режиме TUN сайты могут не открываться",
                         f"{who} ставит свой DNS, а защита от утечек в TUN не пускает его запросы наружу: Telegram "
                         "работает, а сайты нет.", where="Подключение",
                         fix="Включи «Режим совместимости» — сети и DNS этой программы пойдут мимо туннеля.",
                         action="compat_on")
        elif res["adapters"]:
            who = ", ".join(res["vpn"]) or ", ".join(res["adapters"])
            self.problem("other_vpn", f"Включён другой VPN: {who}",
                         "Два VPN сразу перехватывают одни и те же маршруты — сайты могут идти мимо Enigma или не "
                         "открываться совсем.", where="Подключение", fix="Выключи другой VPN (или закрой его программу).")
        else:
            self.resolve("other_vpn")
        return res

    DPI_TITLE_FILES = {"zapret": "Zapret", "byedpi": "ByeDPI"}

    def dpi_files_check(self, error: str = "") -> list[str]:
        """1.35: файлы Zapret или ByeDPI пропали (их удалил антивирус) — «!» с инструкцией и «Скачать заново».
        error — текст ошибки запуска: «файл содержит вирус» тоже значит антивирус."""
        broken = [w for w in ("zapret", "byedpi") if dpi.missing_files(self.dpi_paths, w)]
        if error and dpi.looks_quarantined(error):
            broken = broken or [w for w in ("zapret", "byedpi") if self.DPI_TITLE_FILES[w] in error or w in error.lower()] \
                or ["zapret"]
        if not broken:
            self.resolve("av_deleted")
            return []
        names = ", ".join(self.DPI_TITLE_FILES[w] for w in broken)
        files = sorted({f for w in broken for f in dpi.missing_files(self.dpi_paths, w)})
        self.problem("av_deleted", f"Антивирус удалил файлы {names}",
                     (("Не хватает: " + ", ".join(files[:6]) + ". ") if files else "") +
                     "Это обычное дело: антивирусы не любят программы, которые меняют сетевые пакеты (WinDivert).",
                     where="Ускорение",
                     fix=f"Добавь папку {self.paths.bin_dir} в исключения антивируса (Безопасность Windows → Защита от "
                         "вирусов и угроз → Управление настройками → Исключения), потом нажми «Скачать заново».",
                     level="error", action="dpi_redownload")
        return broken

    def dpi_redownload(self) -> str:
        """Кнопка «Скачать заново»: заново скачать Zapret и ByeDPI, у которых пропали файлы, и включить ускорение."""
        broken = [w for w in ("zapret", "byedpi") if dpi.missing_files(self.dpi_paths, w)] or \
            [w for w in ("zapret", "byedpi") if self.dpi_errors.get(w) and dpi.looks_quarantined(self.dpi_errors[w])]
        if not broken:
            broken = ["zapret"] if self.dpi_main() == "zapret" else ["byedpi"]
        for which in broken:
            if which == "zapret" and not self.dpi_supported:
                continue
            self.progress(f"Скачиваю {self.DPI_TITLE_FILES[which]} заново")
            if which == "zapret":
                ver = self._fetch_any(lambda p: dpi.download_zapret(self.dpi_paths, p), "zapret")
            else:
                ver = self._fetch_any(lambda p: dpi.download_byedpi(self.dpi_paths, p), "ByeDPI")
            self.log(f"{self.DPI_TITLE_FILES[which]} скачан заново: версия {ver or '?'}.")
        still = self.dpi_files_check()
        if still:
            raise RuntimeError("Файлы снова пропали — антивирус удаляет их сразу. Добавь папку программы в исключения "
                               "антивируса и нажми «Скачать заново» ещё раз.")
        if self.dpi_main() != "off":
            self.start_dpi(verify=True)
        return ", ".join(self.DPI_TITLE_FILES[w] for w in broken)

    def _conflicts_quiet(self) -> None:
        try:
            self.dpi_files_check()
            self.conflicts_check(force=True)
        except Exception as exc:
            self.log(f"Проверка чужого обхода не удалась: {exc}")

    FOREIGN_STOP_GAP = 600  # с: сам останавливает чужой обход не чаще раза в 10 минут (не биться с ним по кругу)

    def _foreign_auto_stop(self, res: dict) -> bool:
        """1.36.3: Zapret программы включён, а рядом работает чужой zapret / GoodbyeDPI — остановить его самому (как
        кнопкой «Остановить»: служба — на ручной запуск). Два обхода сразу ломают YouTube и Google даже через VPN.
        Выключить — «Профессиональные» → «Сам останавливать чужой обход». True — что-то остановлено."""
        if not (self.settings.get("foreign_dpi_auto", True) and self.settings.get("zapret_enabled")
                and self.dpi_supported and self.dpi_main() == "zapret"):
            return False
        if time.time() - getattr(self, "_foreign_stop_at", 0.0) < self.FOREIGN_STOP_GAP:
            return False
        self._foreign_stop_at = time.time()
        try:
            r = self.admin.run("stop_foreign_dpi", [])
        except Exception as exc:  # noqa: BLE001 — нет прав: останется «!» с кнопкой
            self.log(f"Чужой обход замедлений ({', '.join(res['dpi'])}) не остановлен: {exc}")
            return False
        what = list(r.get("stopped") or []) + list(r.get("killed") or []) if r.get("ok") else []
        if what:
            self.log(f"Работал чужой обход замедлений ({', '.join(res['dpi'])}) — остановил его сам, чтобы не мешал "
                     f"Zapret программы: {', '.join(what)}. Служба переведена на ручной запуск.")
        return bool(what)

    def conflicts_stop(self) -> str:
        """Кнопка «Остановить»: чужой обход — через помощника с правами (только службы и процессы из его списка)."""
        from .elevated import AdminError
        self.progress("Останавливаю чужой обход замедлений")
        try:
            r = self.admin.run("stop_foreign_dpi", [])
        except AdminError as exc:
            raise RuntimeError(f"Не получилось остановить: {exc}") from exc
        if not r.get("ok"):
            raise RuntimeError(f"Не получилось остановить: {r.get('error') or 'неизвестная ошибка'}")
        what = ", ".join(list(r.get("stopped") or []) + list(r.get("killed") or [])) or "ничего не нашлось"
        self.log(f"Чужой обход замедлений остановлен: {what}.")
        res = self.conflicts_check(force=True)
        if not res["dpi"] and self.dpi_main() == "zapret" and self.dpi_supported:
            self.start_dpi(verify=True)  # теперь Zapret программы работает один — включаем заново
        return what

    def _set_dpi_mode(self, mode: str, force: bool = False) -> None:
        """force — способ тот же, но путь другой (например, WARP с другими обманками): ядро перезапустить."""
        changed = mode != self.dpi_mode
        self.dpi_mode = mode
        if changed:
            self.dpi_last = {}
            self.notify("status")
        if changed or force:
            if self.connected:
                self.reconnect(urgent=True)  # YouTube и Discord идут по-новому — иначе они сломаны
            else:
                self._accel_core_sync()

    # ---------- 1.32: главный способ ускорения и «переключаться при неудаче» ----------

    DPI_MAINS = ("zapret", "byedpi", "warp", "off")
    DPI_TITLES = {"zapret": "Zapret", "byedpi": "ByeDPI", "warp": "WARP"}

    def dpi_main(self) -> str:
        """Главный способ ускорения YouTube и Discord. Старые настройки (до 1.32) — по zapret_enabled и byedpi_role."""
        s = self.settings
        m = s.get("dpi_main")
        if m in self.DPI_MAINS:
            return m
        role = s.get("byedpi_role", "backup")
        if role == "main":
            return "byedpi"
        if s.get("zapret_enabled"):
            return "zapret"
        return "byedpi" if role == "backup" else "off"

    def dpi_fallback(self) -> bool:
        """«Переключаться при неудаче». Старые настройки: включены оба способа (zapret и запасной ByeDPI)."""
        s = self.settings
        if s.get("dpi_main") in self.DPI_MAINS:
            return bool(s.get("dpi_fallback", True))
        return bool(s.get("zapret_enabled") and s.get("byedpi_role", "backup") != "off")

    def _dpi_order(self) -> list[str]:
        """Главный способ, а при «переключаться при неудаче» — остальные: zapret → ByeDPI → WARP."""
        main = self.dpi_main()
        if main == "off":
            return []
        rest = [x for x in ("zapret", "byedpi", "warp") if x != main]
        return [main] + (rest if self.dpi_fallback() else [])

    def _set_dpi_main(self, main: str, fallback: bool) -> None:
        """Новые настройки → старые ключи (их читают подбор стратегий, обновления, файл настроек, Семья)."""
        s = self.settings
        s["dpi_main"] = main
        s["dpi_fallback"] = bool(fallback)
        on = main != "off"
        s["zapret_enabled"] = main == "zapret" or (on and fallback and self.dpi_supported)
        s["byedpi_role"] = "main" if main == "byedpi" else ("backup" if on and fallback else "off")

    def warp_accel_ready(self) -> bool:
        """WARP для ускорения: есть свой WARP и ядро умеет шум (без него WireGuard в России обычно блокируют)."""
        return bool(self.own_warp() and self.paths.xray_exists() and warpauto.core_ok(self.xray_ver or ""))

    def _start_warp_accel(self, verify: bool) -> bool:
        """WARP для YouTube и Discord: verify — подобрать обманки временным ядром; иначе — запомненные для сети."""
        if not self.own_warp():
            # создать сам: если ты выбрал WARP главным или разрешил программе запасной WARP («Автоматика»)
            if not verify or not (self.dpi_main() == "warp" or self.settings.get("warp_fallback", True)):
                return False
            self.progress("Создаю бесплатный WARP для ускорения")
            self.create_warp()
        if not self.warp_accel_ready():
            self.dpi_errors["warp"] = "ядро Xray старое — обнови его на странице «Обновления»"
            return False
        if verify:
            srv = self.warp_pick(trust_recent=self._dpi_starting)
            if not srv:
                self.dpi_errors["warp"] = "WARP в этой сети не отвечает ни с одним набором обманок"
                return False
            ob = srv.outbound
        else:
            net = self._warp_net()
            saved = (self.settings.get("warp_nets") or {}).get(net) if net else None
            ob = self.warp_xray(saved).outbound
        ob = dict(ob, tag="warpaccel")
        self._warp_accel_ob = ob
        self.dpi_errors.pop("warp", None)
        return True

    # ---------- 1.32: ускорение без VPN (ByeDPI и WARP нужен работающий движок) ----------

    def _accel_core_wanted(self) -> bool:
        return (self.method() == "off" and self.dpi_mode in ("byedpi", "warp") and not self.connected
                and not self.kill_on and not self.awg_active and bool(self.settings.get("accel_core", True))
                and self.paths.xray_exists())

    def _accel_core_sync(self) -> None:
        """«Без VPN»: zapret работает сам, а ByeDPI и WARP — только через ядро. Поднять, перезапустить или убрать его."""
        want = self._accel_core_wanted()
        if not want:
            if self.accel_core:
                self._take_down()
                self.log("Ускорение без VPN: движок остановлен.")
                self.notify("status")
            return
        try:
            with self._conn_lock:
                self._bring_up(self.ACCEL, self.paths.xray)
                self.accel_core = True
            self._accel_fail = 0
            self.resolve("accel_core")
            self.log(f"Ускорение без VPN: YouTube и Discord идут через {self.DPI_TITLES[self.dpi_mode]}, "
                     "остальное — напрямую.")
        except Exception as exc:
            self._take_down()  # системный прокси не должен смотреть на неработающий порт
            self._accel_fail += 1
            self.problem("accel_core", "Ускорение без VPN не запустилось", str(exc), where="Ускорение",
                         fix="Выбери Zapret главным способом ускорения — ему движок не нужен.", level="warn")
            self.log(f"Ускорение без VPN: движок не запустился ({exc}).")
        self.notify("status")

    def _network_key(self) -> str:
        """Сеть, для которой запоминается стратегия (у разных провайдеров работают разные).
        Ключ — первые две части внешнего IP без VPN; сам адрес не сохраняется."""
        cached = getattr(self, "_net_cache", None)
        if cached and time.time() - cached[1] < 600:
            return cached[0]
        try:
            ip = services.exit_info(self._direct_http()).get("ip") or ""
        except Exception:
            ip = ""
        key = ".".join(ip.split(".")[:2]) if ip.count(".") == 3 else ""
        self._net_cache = (key, time.time())
        return key

    def _zapret_strategies(self) -> list[dict]:
        return dpi.list_strategies(self.dpi_paths.zapret_dir)

    def _zapret_by_name(self, name: str) -> dict | None:
        return next((x for x in self._zapret_strategies() if x["name"] == name), None)

    def _check_dpi_path(self, socks_port: int | None, light: bool = False) -> dict:
        checks = None
        if light:  # лёгкая фоновая проверка — меньше трафика
            checks = {"youtube": [("www.youtube.com", "/", 120_000)], "discord": [("discord.com", "/api/v9/experiments", 2_000)]}
        if socks_port is None:
            socks_port = self._direct_socks()  # в режиме TUN «напрямую» — через служебный вход ядра
        return dpi.check_targets(socks_port, targets=self._dpi_targets(), timeout=6.0 if light else 8.0, checks=checks)

    @staticmethod
    def _dpi_ok(res: dict) -> bool:
        return bool(res) and all(r.get("ok") for r in res.values())

    def _start_zapret(self, name: str) -> bool:
        strat = self._zapret_by_name(name)
        if not strat:
            self.dpi_errors["zapret"] = f"стратегия «{name}» не найдена — нажми «Подобрать лучшую»"
            return False
        dpi.add_custom_domains(self.dpi_paths.zapret_dir, self.dpi_domains())
        dpi.ensure_list_files(strat["args"])
        ips = self._vpn_server_ips()
        dpi.set_exclude_ips(strat["args"], ips)
        self.zapret.exclude_ips = sorted(ips)
        self.zapret.start(strat)
        if self.zapret.no_extra_exclude and not getattr(self, "_zx_logged", False):
            self._zx_logged = True
            self.log("Zapret: эта сборка не принимает исключение VPN-серверов во всех своих профилях — запущен как раньше.")
        self.dpi_errors.pop("zapret", None)
        return True

    def _vpn_server_ips(self, limit: int = 12) -> set[str]:
        """Адреса VPN-серверов, к которым программа подключается (текущий, лучшие из пула и свои), — чтобы zapret
        их не трогал. Имена — через DNS (по 3 с на имя, параллельно).
        1.39.5: и адреса IPv6 (раньше отбрасывались — запасной вход «· IPv6» своего сервера zapret «чинил»), все
        входы своего протокола и адреса своих серверов из списка (даже если сервер сейчас не в лучших «Авто»)."""
        servers = []
        if self.current:
            servers.append(self.current)
        try:
            servers += self.ranked_pool()[:limit]
        except Exception:
            pass
        # 1.39.3: и AmneziaWG/WARP (их нет в пуле «Авто») — чтобы zapret не трогал их UDP рядом с туннелем
        servers += [s for s in self.servers if s.engine == "awg"][:limit]
        servers += [s for s in self.servers if dialect.is_vproto(s)][:limit * 2]
        ips, names = set(), set()

        def take(h: str) -> None:
            h = (h or "").strip().strip("[]")
            if not h or is_private_host(h):
                return
            try:
                ips.add(str(ipaddress.ip_address(h)))
            except ValueError:
                names.add(h)

        for srv in servers:
            if srv.stub:
                continue
            if srv.pinned_ip:
                take(srv.pinned_ip)
            take(srv.address)
        for h in self.settings.get("vps_hosts") or []:
            if isinstance(h, dict):
                take(str(h.get("host") or ""))
                take(str(h.get("ip6") or ""))

        def look(h):
            try:
                return {i[4][0] for i in socket.getaddrinfo(h, None, 0, socket.SOCK_STREAM)}
            except (OSError, UnicodeError):
                return set()
        if names:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for got in pool.map(look, sorted(names)[:limit * 3]):
                    ips |= {ip.split("%")[0] for ip in got if not self._bogus_ip(ip.split("%")[0])}
        return {ip for ip in ips if not self._bogus_ip(ip)}

    def _zapret_exclude_update(self) -> None:
        """Подключились к серверу, которого нет в исключениях zapret, — дописать и перезапустить zapret."""
        if self.dpi_mode != "zapret" or not self.zapret.running_name:
            return
        strat = self._zapret_by_name(self.settings.get("zapret_strategy", ""))
        if not strat:
            return
        ips = self._vpn_server_ips()
        changed = dpi.set_exclude_ips(strat["args"], ips)
        if self.dpi_paths.winws_kind == "winws2" and sorted(ips) != self.zapret.exclude_ips:
            changed = True  # zapret2: адреса — в параметрах, файл ему не нужен
        if strat and changed:
            self.zapret.exclude_ips = sorted(ips)
            try:
                self.zapret.start(strat)
                self.log("Zapret: новый VPN-сервер добавлен в исключения — zapret его не трогает.")
            except (dpi.DpiError, RuntimeError, OSError) as exc:
                self.log(f"Zapret: {exc}")

    def _zapret_iface_check(self) -> None:
        """Сменилась сеть (Wi-Fi ↔ кабель) или включился TUN: zapret привязан к номеру адаптера — перезапустить на
        нужном. 1.34: zapret работал без привязки (адаптер не нашёлся), а теперь включён TUN — тоже перезапуск; если
        адаптер так и не нашёлся — zapret выключается: на адаптере VPN он ломает сайты (Google)."""
        if self.dpi_mode != "zapret" or not self.zapret.running_name:
            return
        idx = tun.physical_ifindex()
        if idx and idx == self.zapret.running_iface:
            return
        if not idx and (self.zapret.running_iface or not self.tun_active):
            return
        try:
            self._start_zapret(self.settings.get("zapret_strategy", ""))
            self.log("Zapret: сеть сменилась — перезапущен на новом адаптере.")
        except (dpi.DpiError, RuntimeError, OSError) as exc:
            self.zapret.stop()
            self.dpi_errors["zapret"] = str(exc)
            self.log(f"Zapret: {exc}")

    def _start_byedpi(self, args: str) -> bool:
        if not args:
            return False
        self.byedpi.start(args)
        self.dpi_errors.pop("byedpi", None)
        return True

    def admin_task_apply(self) -> None:
        """1.36.3: «Не спрашивать разрешение Windows каждый раз». Включили — сразу (один раз с окном Windows) ставим
        помощника в Program Files и задачу Планировщика; выключили — убираем задачу."""
        if not elevated.IS_WINDOWS:
            return
        if self.settings.get("admin_task"):
            def install():
                self.admin.ensure()
                if self.admin.task_state() == "stale":
                    if not self.admin.install_now():
                        raise RuntimeError("не удалось установить помощника — подробности в журнале")
            self.run_task("Разрешение Windows: ставлю помощника", install)
        else:
            threading.Thread(target=self.admin.trust_remove, name="admin-untrust", daemon=True).start()

    def start_dpi(self, verify: bool = False, skip: tuple = ()) -> str:
        """Включает ускорение по настройкам: главный способ, при неудаче (если разрешено) — следующий.
        verify=True — сразу проверить YouTube и Discord и, если способ не помогает, перейти к следующему."""
        s = self.settings
        now = time.time()
        order = [n for n in self._dpi_order() if n not in skip and self._dpi_pause.get(n, 0) <= now]
        ready = {
            "zapret": bool(s.get("zapret_enabled") and self.dpi_supported and self.dpi_paths.zapret_installed()
                           and s.get("zapret_strategy")),
            "byedpi": bool(s.get("byedpi_role", "backup") != "off" and self.dpi_paths.byedpi_installed()
                           and s.get("byedpi_strategy")),
            # WARP без проверки — только если он уже есть; с проверкой программа создаст его сама
            "warp": bool(self.paths.xray_exists() and (verify or self.own_warp())),
        }
        mode, fallback, checked = "", "", None
        self.dpi_files_check()  # 1.35: антивирус удалил файлы — сразу «!» с «Скачать заново» (проверка — список файлов)
        if ready["zapret"] and self.dpi_supported and self.conflicts_on:
            try:
                self.conflicts_check()  # 1.35: чужой zapret или GoodbyeDPI — сразу «!» с кнопкой «Остановить»
            except Exception as exc:  # проверка не должна мешать включению
                self.log(f"Проверка чужого обхода не удалась: {exc}")
        for name in [n for n in order if ready[n]]:
            try:
                if name == "zapret":
                    self.byedpi.stop()
                    if not self._start_zapret(s["zapret_strategy"]):
                        continue
                elif name == "byedpi":
                    self.zapret.stop()
                    self._start_byedpi(s["byedpi_strategy"])
                else:
                    self.zapret.stop()
                    self.byedpi.stop()
                    if not self._start_warp_accel(verify):
                        if self.dpi_errors.get("warp"):
                            self.log(f"WARP для ускорения: {self.dpi_errors['warp']}.")
                        continue
                    mode = "warp"  # обманки уже проверены временным ядром (warp_pick)
                    break
            except Cancelled:
                raise
            except (dpi.DpiError, RuntimeError, OSError) as exc:
                self.dpi_errors[name] = str(exc)
                self.log(f"{self.DPI_TITLES[name]}: {exc}")
                if dpi.looks_quarantined(str(exc)):
                    self.dpi_files_check(f"{self.DPI_TITLES[name]}: {exc}")
                continue
            if not verify:
                mode = name
                break
            if name == "zapret":
                time.sleep(1.5)
            res = self._check_dpi_path(self.byedpi.port if name == "byedpi" else None, light=True)
            if self._dpi_ok(res):
                mode, checked = name, res
                break
            fallback = fallback or name
            self.log(f"{self.DPI_TITLES[name]} включился, но YouTube и Discord с ним не открываются.")
        if not mode and fallback:
            # ничего не помогло — возможно, просто нет интернета; оставляем главный способ, дальше разберётся Автопереход
            try:
                if fallback == "zapret":
                    self.byedpi.stop()
                    self._start_zapret(s["zapret_strategy"])
                else:
                    self.zapret.stop()
                    self._start_byedpi(s["byedpi_strategy"])
                mode = fallback
            except dpi.DpiError:
                pass
        if mode != "zapret":
            self.zapret.stop()
        if mode != "byedpi":
            self.byedpi.stop()
        if mode != "warp":
            self._warp_accel_ob = None
        if mode:
            self.log(f"Ускорение YouTube и Discord: работает {self.DPI_TITLES[mode]}.")
            self.resolve("dpi")
        self._dpi_fail = 0
        self._set_dpi_mode(mode, force=mode == "warp")
        if checked:
            self.dpi_last = {"at": time.time(), "mode": mode, **checked}
        return mode

    def stop_dpi(self) -> None:
        self.zapret.stop()
        self.byedpi.stop()
        self._warp_accel_ob = None
        self._set_dpi_mode("")

    def _ensure_dpi_tool(self, which: str) -> None:
        installed = self.dpi_paths.zapret_installed() if which == "zapret" else self.dpi_paths.byedpi_installed()
        if installed:
            return
        self.progress(f"Скачиваю {'zapret' if which == 'zapret' else 'ByeDPI'}")
        if which == "zapret":
            ver = self._fetch_any(lambda p: dpi.download_zapret(self.dpi_paths, p), "zapret")
        else:
            ver = self._fetch_any(lambda p: dpi.download_byedpi(self.dpi_paths, p), "ByeDPI")
        self.log(f"{'Zapret' if which == 'zapret' else 'ByeDPI'} скачан: версия {ver or '?'}.")

    def pick_zapret(self) -> dict | None:
        """Перебирает стратегии zapret и выбирает ту, с которой лучше всего работают YouTube и Discord."""
        if not self.dpi_supported:
            raise RuntimeError("Zapret работает только в Windows.")
        self._ensure_dpi_tool("zapret")
        strategies = self._zapret_strategies()
        if not strategies:
            raise RuntimeError("В сборке zapret не нашлось стратегий — обнови zapret.")
        was = self.dpi_mode
        self.zapret.stop()
        self.byedpi.stop()
        self._set_dpi_mode("")
        self.progress("Подбираю стратегию zapret: проверка без обхода")
        base = self._check_dpi_path(None)
        if self._dpi_ok(base):
            self.log("YouTube и Discord и так открываются без замедления — zapret может и не понадобиться.")
        results = []
        try:
            for i, st in enumerate(strategies, 1):
                self.check_stop()
                self.progress(f"Подбираю стратегию zapret: {i} из {len(strategies)}")
                try:
                    self._start_zapret(st["name"])
                    time.sleep(1.5)
                    res = self._check_dpi_path(None)
                except dpi.DpiAdminError as exc:
                    raise RuntimeError(str(exc)) from exc
                except dpi.DpiError as exc:
                    res = {t: {"ok": False, "kbps": 0, "detail": str(exc)} for t in self._dpi_targets()}
                finally:
                    self.zapret.stop()
                results.append({"name": st["name"], **res})
        finally:
            results.sort(key=dpi.score, reverse=True)
            if results:
                self.settings["zapret_results"] = results
                self.settings["zapret_tested_at"] = time.time()
                self.save()
                self.notify("dpi")
        def _zapret_once(st: dict) -> dict:
            try:
                self._start_zapret(st["name"])
                time.sleep(1.5)
                return self._check_dpi_path(None)
            finally:
                self.zapret.stop()

        best = self._dpi_confirm(results, _zapret_once, "zapret")
        if not best:
            self.log("Ни одна стратегия zapret не помогла — YouTube и Discord пойдут через VPN.")
            if was:
                self.start_dpi()
            return None
        self.settings["zapret_strategy"] = best["name"]
        self.settings["zapret_enabled"] = True
        self._remember_network("zapret", best["name"])
        self.save()
        self.log(f"Лучшая стратегия zapret: {best['name']}.")
        self.start_dpi()
        return best

    def pick_byedpi(self) -> dict | None:
        """Перебирает наборы параметров ByeDPI (и свой, если задан) и выбирает лучший."""
        self._ensure_dpi_tool("byedpi")
        was_zapret = self.dpi_mode == "zapret"
        self.byedpi.stop()
        candidates = [{"name": n, "args": a} for n, a in dpi.BYEDPI_STRATEGIES]
        custom = (self.settings.get("byedpi_custom") or "").strip()
        if custom:
            candidates.insert(0, {"name": "Своя стратегия", "args": custom})
        if was_zapret:
            self.zapret.stop()  # чтобы zapret не влиял на проверку
        results = []
        try:
            for i, st in enumerate(candidates, 1):
                self.check_stop()
                self.progress(f"Подбираю стратегию ByeDPI: {i} из {len(candidates)}")
                try:
                    port = self.byedpi.start(st["args"])
                    res = self._check_dpi_path(port)
                except dpi.DpiError as exc:
                    res = {t: {"ok": False, "kbps": 0, "detail": str(exc)} for t in self._dpi_targets()}
                finally:
                    self.byedpi.stop()
                results.append({"name": st["name"], "args": st["args"], **res})
        finally:
            results.sort(key=dpi.score, reverse=True)
            if results:
                self.settings["byedpi_results"] = results
                self.settings["byedpi_tested_at"] = time.time()
                self.save()
                self.notify("dpi")
        def _byedpi_once(st: dict) -> dict:
            try:
                return self._check_dpi_path(self.byedpi.start(st["args"]))
            finally:
                self.byedpi.stop()

        best = self._dpi_confirm(results, _byedpi_once, "ByeDPI")
        if best:
            self.settings["byedpi_strategy"] = best["args"]
            if self.settings.get("byedpi_role") == "off":
                self.settings["byedpi_role"] = "backup"
            self._remember_network("byedpi", best["args"])
            self.save()
            self.log(f"Лучшая стратегия ByeDPI: {best['name']} ({best['args']}).")
        else:
            self.log("Ни одна стратегия ByeDPI не помогла.")
        self.start_dpi()
        return best

    def _dpi_confirm(self, results: list, once, what: str) -> dict | None:
        """1.39.3: лучшую стратегию проверяем ещё раз — у провайдера способ часто срабатывает через раз,
        и выбранный «на удачу» потом не работает. Не подтвердилась — следующая (до 4); ни одна — лучшая из
        первого круга, как раньше."""
        good = [r for r in results if dpi.score(r)[0] > 0]
        for r in good[:4]:
            self.check_stop()
            self.progress(f"Подбираю стратегию {what}: перепроверяю «{r['name']}»")
            try:
                again = once(r)
            except dpi.DpiAdminError:
                raise
            except dpi.DpiError:
                again = {}
            if again and dpi.score({"name": r["name"], **again})[0] > 0:
                return r
            self.log(f"Стратегия {what} «{r['name']}» сработала только раз из двух — пропускаю.")
        return good[0] if good else None

    def _remember_network(self, which: str, value: str) -> None:
        key = self._net_id()  # 1.29: по роутеру, а не по внешнему IP (он менялся — стратегии «забывались»)
        if key:
            self.settings.setdefault("dpi_networks", {}).setdefault(key, {})[which] = value

    def _apply_network_strategies(self) -> None:
        """В другой сети (у другого провайдера) берём стратегии, подобранные для неё."""
        key = self._net_id()
        saved = (self.settings.get("dpi_networks") or {}).get(key) if key else None
        if saved:
            if saved.get("zapret"):
                self.settings["zapret_strategy"] = saved["zapret"]
            if saved.get("byedpi"):
                self.settings["byedpi_strategy"] = saved["byedpi"]

    def select_zapret(self, name: str) -> None:
        if not self._zapret_by_name(name):
            raise RuntimeError("Такой стратегии нет.")
        self.settings["zapret_strategy"] = name
        self.settings["zapret_enabled"] = True
        self._remember_network("zapret", name)
        self.save()
        self.start_dpi()

    @staticmethod
    def _clean_byedpi_args(args: str) -> str:
        args = " ".join((args or "").split())
        if not args or not args.startswith("-") or re.search(r'[\x00-\x1f"&|<>^%]', args):
            raise RuntimeError("Впиши параметры ByeDPI, например --disorder 1.")
        return args

    def select_byedpi(self, args: str) -> None:
        args = self._clean_byedpi_args(args)
        self.settings["byedpi_strategy"] = args
        if self.settings.get("byedpi_role") == "off":
            self.settings["byedpi_role"] = "backup"
        self._remember_network("byedpi", args)
        self.save()
        self.start_dpi()

    def test_byedpi_custom(self, args: str) -> dict:
        args = self._clean_byedpi_args(args)
        self._ensure_dpi_tool("byedpi")
        self.settings["byedpi_custom"] = args
        was = self.dpi_mode
        self.byedpi.stop()
        self.progress("Проверяю свою стратегию ByeDPI")
        try:
            port = self.byedpi.start(args)
            res = self._check_dpi_path(port)
        except dpi.DpiError as exc:
            res = {t: {"ok": False, "kbps": 0, "detail": str(exc)} for t in self._dpi_targets()}
        finally:
            self.byedpi.stop()
        item = {"name": "Своя стратегия", "args": args, **res}
        lst = [x for x in self.settings.get("byedpi_results", []) if x.get("args") != args] + [item]
        lst.sort(key=dpi.score, reverse=True)
        self.settings["byedpi_results"] = lst
        self.save()
        self.notify("dpi")
        ok = self._dpi_ok(res)
        self.log("Своя стратегия ByeDPI работает." if ok else "Своя стратегия ByeDPI не помогла.")
        if was:
            self.start_dpi()
        return item

    def dpi_check_port(self) -> int | None:
        """Через какой вход проверять YouTube и Discord: ByeDPI — его порт, WARP — вход ядра, zapret — напрямую."""
        if self.dpi_mode == "byedpi":
            return self.byedpi.port
        if self.dpi_mode == "warp" and self.core_running:
            return self.ports.get("socks")
        return None

    def check_dpi(self) -> dict:
        """Проверяет YouTube и Discord тем путём, которым они идут сейчас."""
        self.progress("Проверяю YouTube и Discord")
        res = self._check_dpi_path(self.dpi_check_port())
        self.dpi_last = {"at": time.time(), "mode": self.dpi_mode, **res}
        self.notify("dpi")
        ok = self._dpi_ok(res)
        self.log("Проверка: YouTube и Discord открываются." if ok else "Проверка: YouTube или Discord не открываются.")
        return self.dpi_last

    def set_dpi(self, values: dict) -> bool:
        """Меняет настройки обхода. Возвращает True, если нужно перезапустить обход."""
        s = self.settings
        restart = False
        for key in ("zapret_enabled", "dpi_youtube", "dpi_discord", "dpi_steam"):
            if key in values:
                s[key] = bool(values[key])
                restart = True
                if key == "zapret_enabled":
                    s["dpi_main"] = ""  # старый выключатель — главный способ снова по старым ключам
        if values.get("byedpi_role") in ("main", "backup", "off"):
            s["byedpi_role"] = values["byedpi_role"]
            s["dpi_main"] = ""
            restart = True
        if values.get("dpi_main") in self.DPI_MAINS or "dpi_fallback" in values:
            main = values.get("dpi_main") if values.get("dpi_main") in self.DPI_MAINS else self.dpi_main()
            fb = bool(values["dpi_fallback"]) if "dpi_fallback" in values else self.dpi_fallback()
            if main == "zapret" and not self.dpi_supported:
                raise RuntimeError("Zapret работает только в Windows.")
            self._set_dpi_main(main, fb)
            restart = True
        if "dpi_custom" in values:
            lines = []
            for ln in str(values["dpi_custom"]).splitlines():
                try:
                    entry = routing.normalize_entry(ln)
                except ValueError:
                    continue
                if entry and entry[0] == "domain" and entry[1].startswith(("domain:", "full:")):
                    lines.append(entry[1].split(":", 1)[1])
            s["dpi_custom"] = "\n".join(dict.fromkeys(lines))
            restart = True
        self.save()
        self.notify("dpi")
        return restart

    def update_dpi(self, auto: bool = False) -> None:
        """Обновляет zapret и ByeDPI с GitHub. Сначала сверяет номер версии; качает, только если вышла новая."""
        proxy = self.ports.get("health") if self.connected else None
        self.settings["last_dpi_check"] = time.time()
        self.save()
        jobs = []
        if self.dpi_supported and (self.settings.get("zapret_enabled") or self.dpi_paths.zapret_installed()):
            jobs.append(("zapret", dpi.ZAPRET_REPO))
        if self.settings.get("byedpi_role") != "off" or self.dpi_paths.byedpi_installed():
            jobs.append(("byedpi", dpi.BYEDPI_REPO))
        errors = []
        for which, repo in jobs:
            self.check_stop()
            title = "zapret" if which == "zapret" else "ByeDPI"
            self.progress(f"Проверяю обновление {title}")
            running = (self.dpi_mode == which)
            try:
                rel = dpi.latest_release(repo, proxy)
                tag = str(rel.get("tag_name") or "").lstrip("vV")
                if tag and tag == self.dpi_paths.version(which):
                    continue
                self.progress(f"Скачиваю {title} {tag}")
                if which == "zapret":
                    self.zapret.stop()  # работающий winws.exe нельзя заменить
                    dpi.download_zapret(self.dpi_paths, proxy, rel)
                else:
                    self.byedpi.stop()
                    dpi.download_byedpi(self.dpi_paths, proxy, rel)
                self.log(f"{title} обновлён: версия {tag or '?'}.")
            except Cancelled:
                raise
            except Exception as exc:  # сеть или GitHub: в фоне — тихо в журнал, по кнопке — понятной ошибкой
                text = exc.args[0] if isinstance(exc, dpi.DpiError) and exc.args else netutil.human_error(exc)
                self.log(f"Не удалось обновить {title}: {text}")
                errors.append(f"{title}: {text}")
            finally:
                if running and self.dpi_mode == which and not (self.zapret.running_name or self.byedpi.alive()):
                    self.start_dpi()
        self.notify("dpi")
        if errors and not auto:
            raise RuntimeError("; ".join(f"Не удалось обновить {x}" for x in errors))

    def setup_dpi(self) -> str:
        """Подбирает стратегии для включённых способов, у которых их ещё нет, и включает обход."""
        if self.dpi_main() == "warp" and self.dpi_mode != "warp":
            self.start_dpi(verify=True)  # WARP не ждёт подбора стратегий zapret и ByeDPI
        text = self._auto_setup_dpi()
        if not self.dpi_mode and self._dpi_order():
            self.start_dpi(verify=True)
        return text

    def _auto_setup_dpi(self) -> str:
        """Шаг автонастройки: скачать нужное и подобрать стратегии, которых ещё нет."""
        s = self.settings
        done = []
        if not self.dpi_supported:
            return ""
        if self.dpi_main() == "warp" and self.dpi_mode == "warp":
            return ""  # главный — WARP, и он работает: стратегии запасных подберутся, когда понадобятся
        try:
            if s.get("zapret_enabled"):
                if s.get("zapret_strategy") and not self.dpi_paths.zapret_installed():
                    self._ensure_dpi_tool("zapret")  # стратегия пришла из файла настроек — проверим, что она есть
                    if not self._zapret_by_name(s["zapret_strategy"]):
                        s["zapret_strategy"] = ""
                if not s.get("zapret_strategy"):
                    best = self.pick_zapret()
                    done.append(f"zapret — {best['name']}" if best else "zapret не помог")
            if s.get("byedpi_role") != "off":
                if s.get("byedpi_strategy") and not self.dpi_paths.byedpi_installed():
                    self._ensure_dpi_tool("byedpi")
                if not s.get("byedpi_strategy"):
                    best = self.pick_byedpi()
                    done.append(f"ByeDPI — {best['name']}" if best else "ByeDPI не помог")
        except Cancelled:
            raise
        except Exception as exc:
            self.log(f"Обход замедлений не настроился: {exc}")
            done.append("обход замедлений не настроился")
        if not done and not self.dpi_mode and (s.get("zapret_strategy") or s.get("byedpi_strategy")
                                                or (self.dpi_main() == "warp" and self.own_warp())):
            self.start_dpi()
        return ", ".join(done)

    def _dpi_watch(self) -> None:
        """Тихая проверка раз в 5 минут: если обход перестал работать — Автопереход ищет другой способ."""
        if self._dpi_watching:
            return
        self._dpi_watching = True
        try:
            if not self.dpi_mode:
                return
            if self.dpi_mode == "warp":
                # WARP идёт внутри ядра: проверяем YouTube и Discord через вход ядра (они уходят в WARP по правилу)
                alive = self.core_running and self.proc.alive()
                port = self.ports.get("socks")
                if not alive:
                    return  # VPN выключен и ядро не нужно — проверять нечего
            else:
                alive = self.zapret.alive() if self.dpi_mode == "zapret" else self.byedpi.alive()
                port = self.byedpi.port if self.dpi_mode == "byedpi" else None
            res = self._check_dpi_path(port, light=True) if alive else {}
            ok = alive and self._dpi_ok(res)
            if res:
                self.dpi_last = {"at": time.time(), "mode": self.dpi_mode, **res}
            self._dpi_fail = 0 if ok else self._dpi_fail + 1
            if self._dpi_fail >= 2 and self.settings.get("autopilot") and not self.is_busy():
                self._dpi_fail = 0
                self.run_task("Автопереход: обход замедлений", self.dpi_failover)
        except Exception as exc:
            self.log(f"Проверка обхода замедлений: {exc}")
        finally:
            self._dpi_watching = False

    def dpi_failover(self) -> str:
        """Обход перестал работать: другая стратегия → ByeDPI → через VPN."""
        mode = self.dpi_mode
        self.log(f"Автопереход: {self.DPI_TITLES.get(mode, mode)} перестал справляться, ищу замену.")
        fallback = self.dpi_fallback()
        if mode == "warp":
            if self._start_warp_accel(verify=True):  # другие обманки
                self._set_dpi_mode("warp", force=True)
                self.log("Автопереход: WARP снова работает (другие обманки).")
                self.notify("dpi")
                return "warp"
            self._warp_accel_ob = None
            if fallback:
                self._dpi_pause["warp"] = time.time() + 1800  # полчаса не возвращаемся к WARP
                self._set_dpi_mode("")
                self._auto_setup_dpi()  # стратегии запасных способов (если их ещё нет) — и включение
                got = self.dpi_mode or self.start_dpi(verify=True, skip=("warp",))
                if got:
                    return got
            self._set_dpi_mode("")
            self.problem("dpi", "WARP для ускорения перестал работать", "YouTube и Discord идут как всё остальное.",
                         where="Ускорение", fix="Выбери другой способ ускорения или нажми «Автонастройка».")
            return ""
        if mode == "zapret":
            current = self.settings.get("zapret_strategy")
            for item in self.settings.get("zapret_results", []):
                if item["name"] == current or dpi.score(item)[0] == 0:
                    continue
                self.check_stop()
                try:
                    self._start_zapret(item["name"])
                    time.sleep(1.5)
                    if self._dpi_ok(self._check_dpi_path(None)):
                        self.settings["zapret_strategy"] = item["name"]
                        self.save()
                        self.log(f"Автопереход: zapret работает со стратегией {item['name']}.")
                        self.notify("dpi")
                        return "zapret"
                except dpi.DpiError:
                    pass
            self.zapret.stop()
        if self.settings.get("byedpi_role") != "off" and self.dpi_paths.byedpi_installed():
            args = self.settings.get("byedpi_strategy") or ""
            tried = [args] + [x["args"] for x in self.settings.get("byedpi_results", [])
                              if x.get("args") != args and dpi.score(x)[0] > 0]
            for a in [x for x in tried if x][:4]:
                self.check_stop()
                try:
                    port = self.byedpi.start(a)
                    if self._dpi_ok(self._check_dpi_path(port)):
                        self.settings["byedpi_strategy"] = a
                        self.save()
                        self.log("Автопереход: YouTube и Discord идут через ByeDPI.")
                        self._set_dpi_mode("byedpi")
                        self.notify("dpi")
                        return "byedpi"
                except dpi.DpiError:
                    pass
            self.byedpi.stop()
        self.zapret.stop()
        if fallback and self.paths.xray_exists():
            self.check_stop()
            try:
                if self._start_warp_accel(verify=True):
                    self._set_dpi_mode("warp", force=True)
                    self.log("Автопереход: YouTube и Discord идут через WARP.")
                    self.notify("dpi")
                    return "warp"
            except Cancelled:
                raise
            except Exception as exc:
                self.log(f"Автопереход: WARP для ускорения не включился ({exc}).")
        self._set_dpi_mode("")
        self.problem("dpi", "Zapret и ByeDPI перестали работать", "YouTube и Discord идут через VPN.",
                     where="Обход замедлений", fix="Нажми «Подобрать лучшую стратегию» на странице Zapret.")
        self.log("Автопереход: YouTube и Discord временно идут через VPN.")
        return ""

    def dpi_state(self) -> dict:
        s = self.settings
        zres = s.get("zapret_results", [])
        bres = s.get("byedpi_results", [])
        bstrat = s.get("byedpi_strategy", "")
        bname = next((x["name"] for x in bres if x.get("args") == bstrat), "") or \
            next((n for n, a in dpi.BYEDPI_STRATEGIES if a == bstrat), "")
        tr_res = lambda lst: [dict(x, name=i18n.tr(x["name"]), **{t: dict(x[t], detail=i18n.tr(x[t].get("detail", "")))  # noqa: E731
                                                                 for t in ("youtube", "discord") if t in x})
                               for x in lst]
        return {
            "mode": self.dpi_mode, "supported": self.dpi_supported,
            "main": self.dpi_main(), "fallback": self.dpi_fallback(),
            "core": self.accel_core,
            "warp": {"own": bool(self.own_warp()), "ready": self.warp_accel_ready(),
                     "key": (self.own_warp().key if self.own_warp() else ""),  # 1.39.3: «Весь трафик через AmneziaWG»
                     "running": self.dpi_mode == "warp", "error": i18n.tr(self.dpi_errors.get("warp", ""))},
            "zapret": {"enabled": bool(s.get("zapret_enabled")), "installed": self.dpi_paths.zapret_installed(),
                       "version": self.dpi_paths.version("zapret"), "strategy": s.get("zapret_strategy", ""),
                       "tested_at": s.get("zapret_tested_at", 0), "results": tr_res(zres),
                       "error": i18n.tr(self.dpi_errors.get("zapret", "")),
                       "running": self.dpi_mode == "zapret"},
            "byedpi": {"role": s.get("byedpi_role", "backup"), "installed": self.dpi_paths.byedpi_installed(),
                       "version": self.dpi_paths.version("byedpi"), "strategy": bstrat, "strategy_name": i18n.tr(bname),
                       "tested_at": s.get("byedpi_tested_at", 0), "results": tr_res(bres),
                       "custom": s.get("byedpi_custom", ""), "error": i18n.tr(self.dpi_errors.get("byedpi", "")),
                       "running": self.dpi_mode == "byedpi"},
            "sites": {"youtube": bool(s.get("dpi_youtube", True)), "discord": bool(s.get("dpi_discord", True)),
                      "steam": bool(s.get("dpi_steam", False)), "custom": s.get("dpi_custom", "")},
            "last": {k: (dict(v, detail=i18n.tr(v.get("detail", ""))) if isinstance(v, dict) else v)
                     for k, v in self.dpi_last.items()},
        }

    # ---------- перенос настроек и QR-коды ----------

    def export_settings(self, with_subs: bool = False, with_servers: bool = False) -> dict:
        return share.export(self.settings, with_subs, with_servers)

    def import_settings(self, parsed: dict) -> str:
        """Применяет проверенный файл настроек (share.parse). Подписки скачиваются заново."""
        s = self.settings
        dpi_keys = ("zapret_enabled", "zapret_strategy", "byedpi_role", "byedpi_strategy", "dpi_youtube",
                    "dpi_discord", "dpi_steam", "dpi_custom")
        before = tuple(s.get(k) for k in dpi_keys)
        vals = dict(parsed["settings"])
        custom = vals.pop("dpi_custom", None)
        s.update(vals)
        if custom is not None:
            self.set_dpi({"dpi_custom": custom})
        self.save()
        self.log(f"Из файла применено настроек: {len(parsed['settings'])}.")
        subs = 0
        for item in parsed["subscriptions"]:
            self.check_stop()
            try:
                self.add_subscription(item["url"], item.get("name", ""))
                subs += 1
            except Cancelled:
                raise
            except Exception as exc:  # одна плохая подписка не мешает остальным
                self.log(f"Подписка из файла не добавилась: {exc}")
        servers = 0
        if parsed["servers"]:
            try:
                servers = self.add_servers("\n".join(parsed["servers"]))
            except RuntimeError as exc:
                self.log(f"Серверы из файла не добавились: {exc}")
        if self.connected:
            self.reconnect()
        if before != tuple(s.get(k) for k in dpi_keys) and self.dpi_supported:
            self.setup_dpi()
        text = f"Настройки из файла применены. Подписок добавлено: {subs}, серверов: {servers}."
        self.log(text)
        self.notify("summary", text=i18n.tr(text))
        self.notify("status")
        return text

    def ensure_lan_credentials(self, new: bool = False) -> None:
        """Логин и пароль для доступа из сети придумываются сами: короткие, чтобы легко вписать в телефоне."""
        s = self.settings
        if s.get("allow_lan") and s.get("lan_auth", True) and (new or not s.get("lan_pass")):
            import secrets
            alphabet = "abcdefghjkmnpqrstuvwxyz23456789"  # без похожих букв и цифр
            s["lan_user"] = s.get("lan_user") or "pult"
            s["lan_pass"] = "".join(secrets.choice(alphabet) for _ in range(8))
            self.save()

    # ---------- мастер своего сервера ----------

    def vps_bridge(self, host: str, port, user: str, via_id: str, name: str = "") -> list[str]:
        """Мост через российский сервер: ставит на него Xray, который передаёт трафик на твой основной сервер
        (via_id). Ключ основного берётся из его ссылки — второй раз входить на основной сервер не нужно."""
        main = self._vps_find(via_id)
        link = next((x.link for x in self.servers if x.sub_id == "manual" and x.link.startswith("vless://")
                     and x.address == main["host"] and x.port == vps.PORT_TCP and "security=reality" in x.link), "")
        # 1.36: если на основном стоит свой протокол — мост ведёт на него вариантом QUIC (держится, когда TCP
        # морозят), иначе HTTPS; вариант, который при проверке не работал, не берём
        proto = [x for x in self.servers if self.settings.get("exp_proto") and x.sub_id == "manual"
                 and x.address == main["host"] and dialect.kind(x) in ("quic", "https")
                 and (not x.result or x.result.get("ok"))]
        proto.sort(key=lambda x: dialect.kind(x) != "quic")
        fwd = None
        for x in proto:
            try:
                fwd = vps.parse_forward_proto(x.link)
                break
            except vps.VpsError:
                continue
        if fwd is None:
            if not link:
                raise RuntimeError("Не нашёл ключ основного сервера среди своих серверов — настрой его мастером ещё раз.")
            try:
                fwd = vps.parse_forward(link)
            except vps.VpsError as exc:
                raise RuntimeError(str(exc)) from exc
        name = (name or "").strip()[:40] or i18n.tr(vps.BRIDGE_NAME)
        if not self.WL_NAME.search(name):
            name = f"{name} · белые списки"[:60]  # по названию программа узнаёт серверы для белых списков
        links = self.vps_setup(host, port, user, name, body=vps.bridge_script(fwd), sni=vps.RU_SNI)
        for h in self.settings.get("vps_hosts") or []:
            if h.get("host") == vps.check_input(host, port, user)[0]:
                h["bridge_of"] = via_id
        self.save()
        if fwd.get("kind"):
            self.log(f"Мост «{name}» передаёт трафик на «{main.get('name', '')}» своим протоколом ({fwd['kind'].upper()}). "
                     "При белых списках программа берёт его первым.")
        else:
            self.log(f"Мост «{name}» передаёт трафик на «{main.get('name', '')}» по Reality. "
                     "При белых списках программа берёт его первым.")
        return links

    def vps_setup(self, host: str, port, user: str, name: str = "", body: str | None = None,
                  sni: str = vps.SNI) -> list[str]:
        """Настраивает свой VPS через ssh и добавляет его в список. Пароль человек вводит в окне ssh сам."""
        try:
            host, port, user = vps.check_input(host, port, user)
        except vps.VpsError as exc:
            raise RuntimeError(str(exc)) from exc
        name = (name or "").strip()[:60] or i18n.tr("Свой VPS")
        self.log("Мастер своего сервера: подключаюсь к серверу.")
        h = self._vps_known(host, port, user)
        result = self._vps_run(h, body if body is not None else vps.script(), "Сервер не настроился", timeout=900)
        try:
            links = vps.make_links(host, result, name, sni)
        except vps.VpsError as exc:
            raise RuntimeError(f"Сервер не настроился: {exc}") from exc
        key = h.get("key", "")
        entry = self._vps_entry(host, port, user, name)
        entry["key"] = key
        ip6 = vps.ipv6_of(result.split("|")[4]) if result.count("|") == 4 else ""
        if ip6:
            entry["ip6"] = ip6
        self._vps_store_backup(entry)
        self.save()
        added = self.add_servers("\n".join(links))
        self.log(f"Мастер своего сервера: сервер настроен и добавлен ({added} подключения). Проверяю его.")
        mine = [s for s in self.servers if s.link in links]
        if mine:
            self.test_all(mine)
        ok = [s for s in mine if (s.result or {}).get("ok")]
        if ok:
            self.log(f"Свой сервер работает: {', '.join(s.name for s in ok)}.")
        else:
            self.log("Свой сервер настроен, но пока не отвечает. Возможно, хостинг ещё открывает порты — "
                     "проверь через пару минут. Если не заработает, провайдер мог заблокировать адрес сервера.")
        self.notify("servers")
        return links

    # ---------- свой сервер: состояние и доступ для друга ----------
    # Адрес, порт и имя для входа хранятся (зашифрованными), пароль — никогда: его вводят в окне ssh.

    VPS_FRIENDS_MAX = 20

    def _vps_entry(self, host: str, port: int, user: str, name: str = "") -> dict:
        hosts = self.settings.setdefault("vps_hosts", [])
        for h in hosts:
            if h.get("host") == host and int(h.get("port", 22)) == port and h.get("user") == user:
                if name:
                    h["name"] = name
                self.save()
                return h
        h = {"id": secrets.token_hex(4), "host": host, "port": port, "user": user,
             "name": name or i18n.tr("Свой VPS"), "friends": [], "status": {}}
        hosts.append(h)
        self.save()
        return h

    def _vps_find(self, vps_id: str) -> dict:
        h = next((h for h in self.settings.get("vps_hosts") or [] if h.get("id") == vps_id), None)
        if not h:
            raise RuntimeError("Этот сервер не найден — добавь его ещё раз.")
        return h

    def vps_view(self) -> list[dict]:
        """Свои серверы для окна программы (без ключей друзей — их отдаёт только QR-код)."""
        return [{"id": h["id"], "name": h.get("name", ""), "host": h["host"], "port": h.get("port", 22),
                 "user": h.get("user", "root"), "status": h.get("status") or {}, "bridge_of": h.get("bridge_of", ""),
                 "key": bool(h.get("key")), "ip6": bool(h.get("ip6")), "warp_exit": bool(h.get("warp_exit")),
                 "links_missing": self._vps_main_missing(h),
                 "sub": {"on": True, "cert": bool(h["sub"].get("cert")), "stale": bool(h["sub"].get("stale")),
                         "why": "" if h["sub"].get("cert") else vps.sub_why_text(h["sub"].get("why", "")),
                         "url": vps.sub_url(h["host"], h["sub"].get("port", vps.SUB_PORT), h["sub"]["me"]),
                         "key": vps.enigma_key(h["host"], h["sub"].get("pin_port", vps.SUB_PIN_PORT), h["sub"]["me"],
                                               h["sub"]["pin"]) if h["sub"].get("pin") else "",
                         "key_why": i18n.tr(h["sub"].get("pin_why", ""))}
                 if (h.get("sub") or {}).get("me") else None,
                 "can_move": not h.get("bridge_of") and os.path.isfile(self._vps_backup_path(h)),
                 "awg": bool((h.get("awg") or {}).get("pub")), "xdns": (h.get("xdns") or {}).get("domain", ""), "icmp": bool(h.get("icmp")),
                 "sched": ({"left": int(h["sched"].get("until") or 0) - schedule.day_of(), "knock": bool(h["sched"].get("knock"))}
                           if isinstance(h.get("sched"), dict) and h["sched"].get("key") else None),
                 "proto": int((h.get("proto") or {}).get("port") or 0),
                 "proto_ports": {k: int((h.get("proto") or {}).get(k) or 0) for k in ("http", "udp", "hop", "https", "quic")},
                 "awg_devices": [{"id": d["id"], "name": d.get("name", ""), "ts": d.get("ts", 0)} for d in h.get("awg_peers") or []],
                 "friends": [{"id": f["id"], "name": f.get("name", ""), "ts": f.get("ts", 0)}
                             for f in h.get("friends") or []]}
                for h in self.settings.get("vps_hosts") or []]

    # ---------- 1.35.1: вход на свой сервер без пароля (ключ ed25519) ----------
    # Закрытый ключ — в data/vps/key.bin, зашифрован DPAPI (прочитать может только этот пользователь Windows);
    # на диск в открытом виде попадает только на время входа (файл с доступом только для себя) и сразу удаляется.
    # Открытая часть дописывается на сервер при ближайшем входе по паролю. Выключить — настройка vps_key_login.

    def _vps_key_dir(self) -> str:
        return os.path.join(self.paths.data_dir, "vps")

    def _vps_pub(self, create: bool = True) -> str:
        """Открытый ключ этого компьютера (одной строкой) или ''. create — создать, если ключа ещё нет."""
        if not self.settings.get("vps_key_login", True):
            return ""
        d = self._vps_key_dir()
        pub_path, key_path = os.path.join(d, "key.pub"), os.path.join(d, "key.bin")
        try:
            if os.path.isfile(pub_path) and os.path.isfile(key_path):
                with open(pub_path, encoding="ascii", errors="replace") as f:
                    return vps.check_pubkey(f.read())
        except (OSError, vps.VpsError):
            pass
        if not create:
            return ""
        try:
            priv, pub = vps.make_key(d)
            data = secure.protect(priv) if secure.available() else priv
            os.makedirs(d, exist_ok=True)
            with open(key_path, "wb") as f:
                f.write(data)
            if not secure.IS_WINDOWS:
                os.chmod(key_path, 0o600)
            with open(pub_path, "w", encoding="ascii") as f:
                f.write(pub + "\n")
            self.log("Свой сервер: создан ключ для входа без пароля (закрытая часть остаётся на этом компьютере).")
            return pub
        except (OSError, vps.VpsError, secure.SecureError) as exc:
            self.log(f"Свой сервер: ключ для входа без пароля не создан ({exc}) — вход по паролю, как раньше.")
            return ""

    @staticmethod
    def _vps_key_id(pub: str) -> str:
        import hashlib
        return hashlib.sha256(pub.encode()).hexdigest()[:12] if pub else ""

    def _vps_key_file(self) -> str:
        """Закрытый ключ во временный файл (доступ — только этому пользователю). Удаляет вызывающий."""
        with open(os.path.join(self._vps_key_dir(), "key.bin"), "rb") as f:
            data = f.read()
        priv = secure.unprotect(data) if secure.available() else data
        path = os.path.join(self._vps_key_dir(), f"k-{secrets.token_hex(6)}")
        vps.write_private_key(path, priv)
        return path

    def _vps_run(self, h: dict, body: str, what: str, timeout: float = 300.0) -> str:
        """Выполняет скрипт на своём сервере и возвращает строку PULT_RESULT. 1.35.1: сначала — по ключу, без окна;
        ключа на сервере нет или он не принят — окно ssh для пароля, и заодно ключ дописывается на сервер."""
        script_path = os.path.join(self.paths.data_dir, "vps_task.sh")
        out_path = os.path.join(self.paths.data_dir, "vps_task.log")
        err_path = os.path.join(self.paths.data_dir, "vps_task.err")
        host, port, user = h["host"], int(h.get("port", 22)), h.get("user", "root")
        pub = "" if h.get("no_key") else self._vps_pub()
        kid = self._vps_key_id(pub)
        try:
            key_path = ""
            if pub and h.get("key") == kid:
                try:
                    key_path = self._vps_key_file()
                except (OSError, secure.SecureError, vps.VpsError) as exc:
                    self.log(f"Свой сервер: ключ не прочитался ({exc}) — вход по паролю.")
                    h["key"] = ""
            if key_path:
                try:
                    self.progress("Вхожу на сервер по ключу")
                    proc = vps.start_batch(host, port, user, key_path, script_path, out_path, err_path, body)
                    try:
                        return vps.wait(proc, out_path, self.progress, self.task_stop().is_set, timeout=timeout)
                    except vps.VpsError as exc:
                        step, error, result = vps.read_progress(out_path)
                        if str(exc) == "остановлено" or step or error or result or proc.returncode != 255:
                            raise
                        why = vps.batch_failure(err_path)
                        if why == "hostkey":
                            raise vps.VpsError("ключ сервера изменился (сервер переустановили?) — удали сервер из "
                                               "программы и добавь заново") from None
                        if why == "net":
                            raise vps.VpsError("сервер не отвечает — проверь, включён ли он") from None
                        h["key"] = ""
                        self.log("Свой сервер: вход по ключу не принят — открываю окно для пароля.")
                finally:
                    try:
                        os.remove(key_path)
                    except OSError:
                        pass
            full = vps.with_key(body, pub) if pub else body
            # 1.39.3: пароль — в окне программы (ssh без окна, пароль ему отдаёт помощник); не вышло спросить
            # (старый ssh) — как раньше, отдельное окно ssh
            got = self._vps_run_password(h, script_path, out_path, err_path, full, timeout, pub, kid)
            if got is not None:
                return got
            self.progress("Открываю окно для входа на сервер — введи там пароль")
            hint = i18n.tr("Enigma: введи пароль от сервера и нажми Enter. Символы пароля не отображаются — "
                           "так и должно быть.")
            proc = vps.start(host, port, user, script_path, out_path, hint, body=full)
            try:
                return vps.wait(proc, out_path, self.progress, self.task_stop().is_set, timeout=timeout)
            finally:
                if pub and vps.key_installed(out_path):
                    h["key"] = kid
        except vps.VpsError as exc:
            if str(exc) == "остановлено":
                raise Cancelled() from exc
            raise RuntimeError(f"{what}: {exc}") from exc
        finally:
            self._vps_last_backup = vps.read_backup(out_path)  # 1.38.3: копия ключей для «Переезда»
            self._vps_last_output = vps.read_shell_out(out_path)  # 1.39.3: «Командная строка сервера»
            for path in (script_path, out_path, err_path):
                try:
                    os.remove(path)
                except OSError:
                    pass

    def _vps_run_password(self, h: dict, script_path: str, out_path: str, err_path: str, body: str, timeout: float,
                          pub: str, kid: str) -> str | None:
        """Вход по паролю без окна ssh: пароль спрашивает окно программы — только когда ssh его действительно
        просит. До 3 попыток. None — этот ssh не умеет брать пароль у помощника (тогда — прежнее окно ssh)."""
        if self.settings.get("vps_console_pw"):
            return None
        helper = vps.askpass_helper(self._vps_key_dir())
        if not helper:
            return None
        host, port, user = h["host"], int(h.get("port", 22)), h.get("user", "root")
        stop = self.task_stop()
        err = ""
        for _attempt in range(3):
            self._vps_ask_cancelled = False
            msg = err
            ap = vps.Askpass(lambda: self._vps_ask_password(h, msg, stop))
            try:
                self.progress("Вхожу на сервер")
                proc = vps.start_password(host, port, user, script_path, out_path, err_path, body, ap, helper)
                try:
                    return vps.wait(proc, out_path, self.progress, lambda: stop.is_set() or self._vps_ask_cancelled,
                                    timeout=timeout)
                except vps.VpsError as exc:
                    if self._vps_ask_cancelled:
                        raise vps.VpsError("остановлено") from None
                    step, error, result = vps.read_progress(out_path)
                    if str(exc) == "остановлено" or step or error or result:
                        raise
                    why = vps.password_failure(err_path)
                    if why == "hostkey":
                        raise vps.VpsError("ключ сервера изменился (сервер переустановили?) — удали сервер из "
                                           "программы и добавь заново") from None
                    if why == "net":
                        raise vps.VpsError("сервер не отвечает — проверь адрес и включён ли сервер") from None
                    if not ap.asked:
                        self.log("Свой сервер: ssh не смог спросить пароль у программы — открываю окно ssh.")
                        return None
                    if why != "pass":
                        raise
                    err = "Пароль не подошёл — попробуй ещё раз."
                    self.log("Свой сервер: пароль не подошёл.")
            finally:
                ap.close()
                if pub and vps.key_installed(out_path):
                    h["key"] = kid
        raise vps.VpsError("пароль трижды не подошёл — проверь его в письме от хостинга или в его панели")

    def _vps_ask_password(self, h: dict, error: str, stop: threading.Event) -> str:
        """Спросить пароль в окне программы (событие vps_pass) и ждать ответа до 5 минут. '' — отменили."""
        with self._vps_ask_lock:
            self._vps_ask_seq = getattr(self, "_vps_ask_seq", 0) + 1
            ask = {"id": str(self._vps_ask_seq), "host": h.get("host", ""), "user": h.get("user", "root"),
                   "name": h.get("name", ""), "error": i18n.tr(error) if error else ""}
            ev = threading.Event()
            self._vps_ask, self._vps_ask_event, self._vps_ask_answer = ask, ev, None
        self.progress("Введи пароль от сервера в окне программы")
        self.notify("vps_pass", **ask)
        end = time.monotonic() + 300
        while not ev.wait(0.5):
            if stop.is_set() or time.monotonic() > end:
                break
        with self._vps_ask_lock:
            ans = self._vps_ask_answer or ""
            self._vps_ask = self._vps_ask_event = self._vps_ask_answer = None
        self.notify("vps_pass_done", id=ask["id"])
        if not ans:
            self._vps_ask_cancelled = True
        return ans

    def vps_password(self, ask_id: str, password: str = "", cancel: bool = False) -> bool:
        """Ответ окна программы на просьбу пароля. Пароль не сохраняется и не пишется в журнал."""
        with self._vps_ask_lock:
            ask, ev = getattr(self, "_vps_ask", None), getattr(self, "_vps_ask_event", None)
            if not ask or ask.get("id") != str(ask_id) or ev is None:
                return False
            self._vps_ask_answer = None if cancel else (password or "")[:1024]
            ev.set()
        return True

    def _vps_known(self, host: str, port: int, user: str) -> dict:
        """Уже сохранённый сервер с этим адресом (чтобы взять его ключ) или новая запись без сохранения."""
        for h in self.settings.get("vps_hosts") or []:
            if h.get("host") == host and int(h.get("port", 22)) == port and h.get("user") == user:
                return h
        return {"host": host, "port": port, "user": user}

    def vps_add(self, host: str, port, user: str, name: str = "") -> dict:
        """Запомнить уже настроенный сервер (например, настроенный раньше) и сразу проверить его состояние."""
        try:
            host, port, user = vps.check_input(host, port, user)
        except vps.VpsError as exc:
            raise RuntimeError(str(exc)) from exc
        tmp = dict(self._vps_known(host, port, user))
        status = self._vps_status_of(tmp)
        h = self._vps_entry(host, port, user, (name or "").strip()[:40])
        h["status"] = status
        h["key"] = tmp.get("key", "")
        self.save()
        self.notify("vps")
        return status

    def _vps_status_of(self, h: dict) -> dict:
        result = self._vps_run(h, vps.status_script(), "Состояние сервера не получено")
        try:
            status = vps.parse_status(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"Состояние сервера не получено: {exc}") from exc
        status["ts"] = int(time.time())
        return status

    def vps_status(self, vps_id: str) -> dict:
        h = self._vps_find(vps_id)
        status = self._vps_status_of(h)
        h["status"] = status
        self.save()
        if status["xray"] != "active":
            self.log(f"Свой сервер «{h['name']}»: Xray не работает. Запусти мастер настройки ещё раз.")
        else:
            self.log(f"Свой сервер «{h['name']}» работает: подключений {status['conns']}, "
                     f"пользователей {status['clients']}.")
        self.notify("vps")
        return status

    # ---------- 1.35.1: панель своего сервера ----------

    def vps_update(self, vps_id: str) -> dict:
        """Обновить Xray на сервере официальным установщиком. Ключи и настройки остаются — все устройства и друзья
        подключаются как раньше. Новая версия не приняла настройки — сервер сам возвращает прежнюю."""
        h = self._vps_find(vps_id)
        result = self._vps_run(h, vps.panel_script("update"), "Xray на сервере не обновился", timeout=600)
        try:
            old, new, ip6 = vps.parse_update(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"Xray на сервере не обновился: {exc}") from exc
        self._vps_store_backup(h)
        if ip6:
            self._vps_add_v6(h, ip6)
        if old == new:
            self.log(f"Свой сервер «{h['name']}»: Xray уже последней версии ({new}).")
        else:
            self.log(f"Свой сервер «{h['name']}»: Xray обновлён {old} → {new}. Ключи и настройки прежние.")
        st = dict(h.get("status") or {})
        if st:
            st["version"] = new if new != "?" else st.get("version", "")
            h["status"] = st
        self.save()
        self.notify("vps")
        return {"old": old, "new": new}

    def _vps_add_v6(self, h: dict, ip6: str) -> int:
        """1.38.3: у сервера есть IPv6 — запасные ссылки «· IPv6» к своим подключениям и ключам друзей
        (те же ключи, другой адрес: бан адреса IPv4 часто оставляет IPv6 рабочим). → сколько добавлено себе."""
        h["ip6"] = ip6
        mine = [s.link for s in self.servers if f"@{h['host']}:" in s.link]
        new = [l for l in vps.v6_links(mine, h["host"], ip6) if l not in mine]
        added = self.add_servers("\n".join(new)) if new else 0
        for fr in h.get("friends") or []:
            links = list(fr.get("links") or [])
            extra = [l for l in vps.v6_links(links, h["host"], ip6) if l not in links]
            if extra:
                fr["links"] = links + extra
        self.save()
        if added:
            self._vps_sub_after(h)
            self.log(f"Свой сервер «{h.get('name')}»: добавлен запасной вход по IPv6 ({added} подключения). "
                     "Если адрес IPv4 заблокируют, программа попробует IPv6. Друзьям — новый QR в «Поделиться».")
        return added

    # ---------- «Переезд сервера» (1.38.3) ----------

    VPS_MOVE_DROP = ("awg", "awg_peers", "xdns", "icmp", "sched", "proto", "status", "warp_exit", "sub")

    def _vps_backup_path(self, h: dict) -> str:
        return os.path.join(self.paths.data_dir, f"vps-{re.sub(r'[^0-9a-z]', '', str(h.get('id', '')))}.backup")

    def _vps_store_backup(self, h: dict) -> bool:
        """Копия ключей основного входа из последнего сеанса на сервере — в файл, зашифрованной (как пароли).
        Это секрет (закрытый ключ Reality): в журналы, отчёты и «Поделиться» не попадает."""
        text, self._vps_last_backup = getattr(self, "_vps_last_backup", ""), ""
        if not text or not h.get("id") or h.get("bridge_of"):
            return False
        try:
            cfg = vps.parse_backup(text)
            data = secure.protect(json.dumps(cfg, separators=(",", ":")).encode("utf-8"))
            path = self._vps_backup_path(h)
            with open(path + ".tmp", "wb") as f:
                f.write(data)
            os.replace(path + ".tmp", path)
            return True
        except (vps.VpsError, OSError, secure.SecureError) as exc:
            self.log(f"Свой сервер «{h.get('name')}»: копия ключей для переезда не сохранилась ({exc}).")
            return False

    def _vps_load_backup(self, h: dict) -> dict:
        try:
            with open(self._vps_backup_path(h), "rb") as f:
                return vps.parse_backup_json(secure.unprotect(f.read()))
        except (OSError, secure.SecureError, ValueError, vps.VpsError) as exc:
            raise RuntimeError("Копии ключей этого сервера нет — переезд с теми же ключами невозможен. "
                               "Её делает программа при установке, «Обновить» или ключе для друга, пока сервер "
                               "доступен.") from exc

    def vps_move(self, vps_id: str, host: str, port, user: str) -> list[str]:
        """Перенести свой сервер на новый VPS с теми же ключами: у тебя и у друзей меняется только адрес.
        Свой протокол, «Расписание», ICMP, DNS-туннель и AmneziaWG на новом сервере ставятся заново кнопками."""
        h = self._vps_find(vps_id)
        if h.get("bridge_of"):
            raise RuntimeError("Мост переносить не нужно — поставь новый мост через основной сервер.")
        try:
            host, port, user = vps.check_input(host, port, user)
        except vps.VpsError as exc:
            raise RuntimeError(str(exc)) from exc
        cfg = self._vps_load_backup(h)
        preset = vps.preset_from_backup(cfg)
        old_host = h["host"]
        if host == old_host:
            raise RuntimeError("Это тот же адрес — переезжать некуда. Если сервер переустановили, используй мастер.")
        self.log(f"Переезд сервера «{h.get('name')}»: ставлю те же ключи на новый сервер.")
        target = self._vps_known(host, port, user)
        result = self._vps_run(target, vps.script(preset), "Новый сервер не настроился", timeout=900)
        parts = result.split("|")
        if not parts or parts[0] != preset["uuid"]:
            raise RuntimeError("Новый сервер не настроился: ключи на нём не совпали с прежними.")
        # ссылки: прежний адрес → новый; старые запасные IPv6 — убрать, новые — добавить
        old_ip6 = h.get("ip6", "")
        new_ip6 = vps.ipv6_of(parts[4]) if len(parts) == 5 else ""

        def move_links(links: list[str]) -> list[str]:
            out = []
            for link in links:
                if old_ip6 and f"@[{old_ip6}]:" in link:
                    continue
                if f"@{old_host}:{vps.PORT_TCP}?" in link or f"@{old_host}:{vps.PORT_XHTTP}?" in link:
                    out.append(link.replace(f"@{old_host}:", f"@{host}:", 1))
            return out + vps.v6_links(out, host, new_ip6)

        mine_old = [s.link for s in self.servers if s.sub_id == "manual"
                    and (f"@{old_host}:" in s.link or (old_ip6 and f"@[{old_ip6}]:" in s.link))]
        mine_new = move_links(mine_old)
        dropped = len(mine_old) - len([l for l in mine_old if not (old_ip6 and f"@[{old_ip6}]:" in l)
                                       and (f":{vps.PORT_TCP}?" in l or f":{vps.PORT_XHTTP}?" in l)])
        gone = set(mine_old)
        self.settings["manual_links"] = [x for x in self.settings.get("manual_links", []) if x.strip() not in gone]
        self._rebuild_servers()
        added = self.add_servers("\n".join(mine_new)) if mine_new else 0
        for fr in h.get("friends") or []:
            fr["links"] = move_links(fr.get("links") or [])
        for k in self.VPS_MOVE_DROP:
            h.pop(k, None)
        h.update({"host": host, "port": port, "user": user, "key": target.get("key", ""), "ip6": new_ip6})
        if not new_ip6:
            h.pop("ip6", None)
        self._vps_store_backup(h)
        self.save()
        self.log(f"Переезд сервера «{h.get('name')}» готов: {added} подключения с прежними ключами на новом адресе."
                 + (f" Убрано {dropped} подключений к прежнему адресу (свой протокол, «Расписание» и т.п.) — "
                    "поставь их заново кнопками сервера." if dropped else "")
                 + " Друзьям — новый QR в «Поделиться» (ключи у них прежние, меняется только адрес).")
        self.notify("servers")
        self.notify("vps")
        mine = [s for s in self.servers if s.link in mine_new]
        if mine:
            self.test_all(mine)
        return mine_new

    def vps_warp_exit(self, vps_id: str, on: bool) -> None:
        """1.38.5: выход сервера в интернет через WARP (сайты и приложения видят адрес Cloudflare, а не сервера)
        или снова напрямую. Сервер сам проверяет WARP до смены конфига; не завелось — всё как было."""
        h = self._vps_find(vps_id)
        if h.get("bridge_of"):
            raise RuntimeError("У моста выход — через основной сервер; WARP включается на основном.")
        result = self._vps_run(h, vps.warp_exit_script(on), "Выход через WARP не включился" if on
                               else "Выход напрямую не включился", timeout=300)
        try:
            now_on, _ip = vps.parse_warp_exit(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"Выход через WARP: {exc}") from exc
        self._vps_store_backup(h)
        if now_on:
            h["warp_exit"] = True
            self.log(f"Свой сервер «{h['name']}»: выход через WARP — сайты и приложения видят адрес Cloudflare, "
                     "а не сервера. Если какой-то сайт стал просить капчу, выход можно вернуть «напрямую».")
        else:
            h.pop("warp_exit", None)
            self.log(f"Свой сервер «{h['name']}»: выход снова напрямую.")
        self.save()
        self.notify("vps")

    def _vps_main_missing(self, h: dict) -> bool:
        """Основного входа своего сервера (REALITY / XHTTP) нет среди своих серверов."""
        if h.get("bridge_of") or not h.get("host") or h.get("status") == "new":
            return False
        mark = (f"@{h['host']}:{vps.PORT_TCP}?", f"@{h['host']}:{vps.PORT_XHTTP}?")
        return not any(m in x for x in self.settings.get("manual_links", []) for m in mark)

    # ---------- 1.39.3: подписка своего сервера — короткая ссылка, обновляется сама ----------

    def _vps_sub_files(self, h: dict) -> dict:
        """{метка: [ссылки]}: у тебя — все свои подключения к этому серверу (кроме AmneziaWG и расписания: их
        приложения из подписки не берут / они меняются каждый день), у друга — его ключ."""
        sub = h.get("sub") or {}
        hosts = [f"@{h['host']}:"] + ([f"@[{h['ip6']}]:"] if h.get("ip6") else [])
        sched = set((h.get("sched") or {}).get("links") or [])
        mine = [x for x in self.settings.get("manual_links", []) if "://" in x and not x.startswith("awg://")
                and x not in sched and any(m in x for m in hosts)]
        files = {sub["me"]: mine} if sub.get("me") else {}
        for fr in h.get("friends") or []:
            if fr.get("sub"):
                files[fr["sub"]] = list(fr.get("links") or [])
        return files

    @staticmethod
    def _vps_sub_link(h: dict, token: str) -> str:
        """Ссылка подписки для QR: с сертификатом Let's Encrypt — https (её понимают все приложения), без него —
        короткий ключ Enigma (сертификат не нужен)."""
        sub = h.get("sub") or {}
        if not sub.get("cert") and sub.get("pin"):
            return vps.enigma_key(h["host"], sub.get("pin_port", vps.SUB_PIN_PORT), token, sub["pin"])
        return vps.sub_url(h["host"], sub.get("port", vps.SUB_PORT), token)

    def vps_long_links(self, vps_id: str) -> list:
        """Кнопка «Длинные ключи»: все свои ключи к этому серверу и ключи друзей — чтобы скопировать по одному."""
        h = self._vps_find(vps_id)
        hosts = [f"@{h['host']}:"] + ([f"@[{h['ip6']}]:"] if h.get("ip6") else [])
        out = []
        for x in self.settings.get("manual_links", []):
            if "://" in x and any(m in x for m in hosts):
                name = unquote(x.rsplit("#", 1)[1]) if "#" in x else x.split("://", 1)[0]
                out.append({"who": "me", "name": name, "link": x})
        for fr in h.get("friends") or []:
            for x in fr.get("links") or []:
                out.append({"who": "friend", "name": fr.get("name", ""), "link": x})
        return out

    def vps_sub(self, vps_id: str) -> str:
        """Поставить (или переставить) подписку на свой сервер. → твоя короткая ссылка."""
        h = self._vps_find(vps_id)
        if h.get("bridge_of"):
            raise RuntimeError("У моста своей подписки нет — она у основного сервера.")
        sub = h.setdefault("sub", {})
        sub.setdefault("me", vps.sub_token())
        sub.setdefault("port", vps.SUB_PORT)
        for fr in h.get("friends") or []:
            fr.setdefault("sub", vps.sub_token())
        try:
            body = vps.sub_script(h["host"], self._vps_sub_files(h), sub["port"], install=True)
        except vps.VpsError as exc:
            raise RuntimeError(f"Подписка не установилась: {exc}") from exc
        result = self._vps_run(h, body, "Подписка не установилась", timeout=600.0)
        try:
            _port, cert, why = vps.parse_sub_full(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"Подписка не установилась: {exc}") from exc
        sub.update({"cert": cert, "why": why, "ts": int(time.time())})
        pport, pin = vps.parse_sub_pin(result)
        if pin:
            sub.update({"pin_port": pport, "pin": pin})
            sub.pop("pin_why", None)
        elif not sub.get("pin"):
            sub["pin_why"] = vps.sub_pin_why(result) or "сервер не ответил про ключ"
            self.log(f"Свой сервер «{h.get('name', '')}»: короткий ключ Enigma не создался — {sub['pin_why']}.")
        self.save()
        url = vps.sub_url(h["host"], sub["port"], sub["me"])
        if pin:
            url = vps.enigma_key(h["host"], pport, sub["me"], pin)
            self.log(f"Свой сервер «{h.get('name', '')}»: короткий ключ Enigma готов — он в карточке сервера. "
                     "Работает в Enigma на ПК и телефоне, сертификат для него не нужен.")
        if cert:
            self.log(f"Свой сервер «{h.get('name', '')}»: подписка готова. Короткая ссылка — в карточке сервера; "
                     "друзьям — их ссылки в «Друзья и устройства». Программа сама обновляет списки на сервере.")
        else:
            self.log(f"Свой сервер «{h.get('name', '')}»: подписка поставлена, но без сертификата она не открывается. "
                     f"{vps.sub_why_text(why)}")
        self.notify("vps")
        return url

    def _vps_sub_after(self, h: dict) -> None:
        """После любой перемены — свежие списки на сервер. Без входа по ключу — не трогаем (окно пароля без спроса
        не открываем): «Обновить» у подписки отправит руками."""
        if not h.get("sub") or not h.get("key") or h.get("bridge_of"):
            if h.get("sub"):
                h["sub"]["stale"] = True
            return
        try:
            body = vps.sub_script(h["host"], self._vps_sub_files(h), h["sub"].get("port", vps.SUB_PORT))
            self._vps_run(h, body, "Подписка не обновилась", timeout=180.0)
            h["sub"].pop("stale", None)
        except Exception as exc:  # подписка — удобство: её сбой не ломает само действие
            h["sub"]["stale"] = True
            self.log(f"Свой сервер «{h.get('name', '')}»: подписка не обновилась ({exc}). Нажми «Обновить» у подписки.")
        self.save()

    def vps_sub_push(self, vps_id: str) -> None:
        """Кнопка «Обновить» у подписки: отправить свежие списки (с окном пароля, если входа по ключу нет)."""
        h = self._vps_find(vps_id)
        if not h.get("sub"):
            raise RuntimeError("Подписки на этом сервере ещё нет.")
        body = vps.sub_script(h["host"], self._vps_sub_files(h), h["sub"].get("port", vps.SUB_PORT))
        result = self._vps_run(h, body, "Подписка не обновилась", timeout=180.0)
        try:
            _port, cert, why = vps.parse_sub_full(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"Подписка не обновилась: {exc}") from exc
        h["sub"].update({"cert": cert, "why": why})
        pport, pin = vps.parse_sub_pin(result)
        if pin:
            h["sub"].update({"pin_port": pport, "pin": pin})
            h["sub"].pop("pin_why", None)
            self.log(f"Свой сервер «{h.get('name', '')}»: короткий ключ Enigma готов — он в карточке сервера. "
                     "Работает в Enigma на ПК и телефоне, сертификат для него не нужен.")
        elif not h["sub"].get("pin"):
            h["sub"]["pin_why"] = vps.sub_pin_why(result) or "сервер не ответил про ключ"
            self.log(f"Свой сервер «{h.get('name', '')}»: короткий ключ Enigma не создался — {h['sub']['pin_why']}.")
        h["sub"].pop("stale", None)
        self.save()
        self.log(f"Свой сервер «{h.get('name', '')}»: подписка обновлена." if cert else
                 f"Свой сервер «{h.get('name', '')}»: подписка обновлена, но без сертификата она не открывается. "
                 f"{vps.sub_why_text(why)}")
        self.notify("vps")

    def vps_relink(self, vps_id: str) -> int:
        """1.39.2: «Вернуть подключения» — основные подключения своего сервера пропали из списка (удалили руками,
        переустановка программы, старая версия). Ключи берутся с самого сервера, на сервере ничего не меняется."""
        h = self._vps_find(vps_id)
        if h.get("bridge_of"):
            raise RuntimeError("У моста подключения добавляются при его установке.")
        text = self._vps_run(h, vps.backup_script(), "Подключения не вернулись", timeout=180.0)
        try:
            cfg = vps.parse_backup(text)
            made = vps.links_from_backup(h["host"], cfg, h.get("name") or "VPS", h.get("ip6", ""))
        except vps.VpsError as exc:
            raise RuntimeError(f"Подключения не вернулись: {exc}") from exc
        self._vps_last_backup = text  # заодно — свежая копия ключей для «Переезда»
        self._vps_store_backup(h)
        have = set(x.strip() for x in self.settings.get("manual_links", []))
        new = [l for l in made if l not in have]
        added = self.add_servers("\n".join(new)) if new else 0
        self._vps_sub_after(h)
        self.log(f"Свой сервер «{h.get('name', '')}»: основные подключения возвращены ({added})." if added else
                 f"Свой сервер «{h.get('name', '')}»: основные подключения уже на месте.")
        self.notify("vps")
        return added

    def vps_restart(self, vps_id: str) -> None:
        h = self._vps_find(vps_id)
        self._vps_run(h, vps.panel_script("restart"), "Xray на сервере не перезапустился", timeout=120)
        self.log(f"Свой сервер «{h['name']}»: Xray перезапущен.")
        self.save()
        self.notify("vps")

    def vps_reboot(self, vps_id: str) -> None:
        h = self._vps_find(vps_id)
        self._vps_run(h, vps.panel_script("reboot"), "Сервер не перезагрузился", timeout=120)
        self.log(f"Свой сервер «{h['name']}» перезагружается — через 1–2 минуты он снова заработает.")
        self.save()
        self.notify("vps")

    def vps_shell(self, vps_id: str, cmd: str) -> dict:
        """1.39.3: «Командная строка сервера» в окне программы: одна команда — один вход (по ключу; без ключа —
        пароль в окне программы). Вывод уходит только в окно (событие vps_shell), в журнал — нет: там могут быть
        ключи и пароли."""
        h = self._vps_find(vps_id)
        try:
            body = vps.shell_script(cmd)
        except vps.VpsError as exc:
            raise RuntimeError(f"Команда не выполнена: {exc}") from exc
        self._vps_last_output = ""
        rc = -1
        try:
            res = self._vps_run(h, body, "Команда не выполнена", timeout=150)
            m = re.match(r"rc=(\d+)", res or "")
            rc = int(m.group(1)) if m else -1
            out = self._vps_last_output
        except RuntimeError as exc:
            out = str(exc)
        self._vps_last_output = ""
        r = {"id": h["id"], "cmd": (cmd or "")[:8000], "out": out, "rc": rc}
        self.notify("vps_shell", **r)
        return r

    def vps_key_forget(self, vps_id: str) -> None:
        """Больше не входить на этот сервер ключом: ключ этого компьютера убирается с сервера."""
        h = self._vps_find(vps_id)
        pub = self._vps_pub(create=False)
        if pub and h.get("key"):
            self._vps_run(h, vps.key_remove_script(pub), "Ключ с сервера не убран", timeout=120)
        h["key"] = ""
        h["no_key"] = True  # 1.35.1: этот сервер — только по паролю (ключ не дописывается снова)
        self.save()
        self.log(f"Свой сервер «{h['name']}»: вход без пароля выключен, ключ этого компьютера с сервера убран.")
        self.notify("vps")

    def vps_friend_add(self, vps_id: str, name: str) -> dict:
        """Отдельный ключ для друга на своём сервере: его можно отозвать, не меняя свой."""
        h = self._vps_find(vps_id)
        friends = h.setdefault("friends", [])
        if len(friends) >= self.VPS_FRIENDS_MAX:
            raise RuntimeError("Слишком много ключей для друзей — сначала удали ненужные.")
        name = (name or "").strip()[:30] or i18n.tr("Друг")
        result = self._vps_run(h, vps.friend_script("add"), "Ключ для друга не создан")
        try:
            links = vps.make_links(h["host"], result, f"{h.get('name') or 'VPS'} · {name}")
        except vps.VpsError as exc:
            raise RuntimeError(f"Ключ для друга не создан: {exc}") from exc
        friend = {"id": result.split("|")[0], "name": name, "ts": int(time.time()), "links": links}
        if h.get("sub"):
            friend["sub"] = vps.sub_token()
        friends.append(friend)
        self._vps_store_backup(h)
        self.save()
        self._vps_sub_after(h)
        self.log(f"Свой сервер «{h['name']}»: создан ключ для «{name}». QR-код — в разделе «Поделиться».")
        self.notify("vps", friend="friend:" + friend["id"], name=name)
        return {"id": friend["id"], "name": name}

    # ---------- AmneziaWG 2.0 на своём сервере и устройства (роутер) ----------

    VPS_AWG_DEVICES_MAX = 20

    def vps_awg(self, vps_id: str, compat: bool = False) -> str:
        """Ставит AmneziaWG 2.0 на свой сервер (рядом с Xray) и добавляет конфиг этого компьютера в свои серверы.
        Ключ устройства создаётся здесь: на сервер уходит только открытый."""
        from . import warp
        h = self._vps_find(vps_id)
        priv, pub = warp.keypair()
        params = vps.awg_params()
        if compat:  # 1.39.1: роутеры и старые приложения понимают только AmneziaWG 2.0
            params.pop("HeaderProtectionKey", None)
        port = 30000 + secrets.randbelow(30000)
        result = self._vps_run(h, vps.awg_script(pub, port, params), "AmneziaWG не установился", timeout=1200.0)
        try:
            spub, port, n = vps.parse_awg_result(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"AmneziaWG не установился: {exc}") from exc
        gen = vps.awg_result_gen(result)
        if gen < 3:  # сервер не умеет 3.1 — ключ шифрования заголовков не нужен ни ему, ни устройствам
            params.pop("HeaderProtectionKey", None)
        conf = vps.awg_client_conf(h["host"], port, spub, priv, n, params, warp.DNS_YANDEX_I1)
        name = f"{h.get('name') or 'VPS'} · AmneziaWG"
        old = [x for x in self.settings.get("manual_links", []) if x.startswith("awg://")
               and (links.parse_link(x) or Server(name="", protocol="")).name == name]
        if old:  # переустановка: прежний конфиг этого сервера больше не подходит
            self.settings["manual_links"] = [x for x in self.settings["manual_links"] if x not in old]
        h["awg"] = {"port": port, "pub": spub, "params": params}
        h["awg_peers"] = []
        self.save()
        self.add_servers(links.awg_link(conf, name))
        if gen >= 3:
            self.log(f"Свой сервер «{h.get('name', '')}»: AmneziaWG 3.1 установлен (заголовки пакетов зашифрованы), конфиг "
                     "этого компьютера добавлен в свои серверы. Подключаться к нему могут только приложения с AmneziaWG 3.1 "
                     "(AmneziaVPN 5.0.1.5 и новее); роутеры со старой прошивкой — нет.")
        else:
            self.log(f"Свой сервер «{h.get('name', '')}»: AmneziaWG 2.0 установлен, конфиг этого компьютера добавлен в свои серверы.")
        self.notify("vps")
        self.notify("servers")
        return name

    def vps_xdns(self, vps_id: str, domain: str) -> str:
        """1.25, эксперимент: DNS-туннель (Xray XDNS) через свой домен — последний запасной путь, когда открыт
        только DNS. На сервер — отдельная служба Xray (основной не трогается), ссылка — в свои серверы."""
        if not self.settings.get("exp_xdns"):
            raise RuntimeError("Сначала включи эксперимент «DNS-туннель» в профессиональных настройках.")
        h = self._vps_find(vps_id)
        try:
            domain = vps.check_domain(domain)
        except vps.VpsError as exc:
            raise RuntimeError(f"DNS-туннель: {exc}") from exc
        uid, pw = str(__import__("uuid").uuid4()), vps.xdns_password()
        result = self._vps_run(h, vps.xdns_script(domain, uid, pw), "DNS-туннель не установился", timeout=900.0)
        try:
            port, _ver, enc = vps.parse_xdns_result(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"DNS-туннель не установился: {exc}") from exc
        name = f"{h.get('name') or 'VPS'} · {i18n.tr(vps.XDNS_NAME)}"
        old = [x for x in self.settings.get("manual_links", []) if x.startswith("vless://")
               and (links.parse_link(x) or Server(name="", protocol="")).name == name]
        if old:  # переустановка: прежний пароль больше не подходит
            self.settings["manual_links"] = [x for x in self.settings["manual_links"] if x not in old]
        h["xdns"] = {"domain": domain, "port": port, "ts": int(time.time())}
        self.save()
        self.add_servers(vps.make_xdns_link(domain, uid, pw, enc, name))
        self._vps_sub_after(h)
        self.log(f"Свой сервер «{h.get('name', '')}»: DNS-туннель установлен, он добавлен в свои серверы.")
        self.notify("vps")
        self.notify("servers")
        return name

    def vps_icmp(self, vps_id: str) -> str:
        """1.37: ICMP-туннель (Xray xicmp) — запасной путь через «пинги», когда к серверу закрыты TCP и UDP.
        На сервер — отдельная служба Xray (основной не трогается), ссылка — в свои серверы (в «Авто» не попадает:
        только выбором руками или запасным). В Windows ядро для него запускает помощник с правами администратора."""
        h = self._vps_find(vps_id)
        uid, pw = str(__import__("uuid").uuid4()), vps.xdns_password()
        result = self._vps_run(h, vps.icmp_script(uid, pw), "ICMP-туннель не установился", timeout=900.0)
        try:
            _port, _ver, enc = vps.parse_icmp_result(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"ICMP-туннель не установился: {exc}") from exc
        name = f"{h.get('name') or 'VPS'} · {i18n.tr(vps.ICMP_NAME)}"
        old = [x for x in self.settings.get("manual_links", []) if x.startswith("vless://")
               and (links.parse_link(x) or Server(name="", protocol="")).name == name]
        if old:  # переустановка: прежний пароль больше не подходит
            self.settings["manual_links"] = [x for x in self.settings["manual_links"] if x not in old]
        h["icmp"] = {"ts": int(time.time())}
        self.save()
        self.add_servers(vps.make_icmp_link(h.get("host", ""), uid, pw, enc, name))
        self._vps_sub_after(h)
        self.log(f"Свой сервер «{h.get('name', '')}»: ICMP-туннель установлен, он добавлен в свои серверы.")
        self.notify("vps")
        self.notify("servers")
        return name

    # ---------- 1.38: «Расписание» и «Стук в дверь» (pult/schedule.py) ----------

    def vps_sched(self, vps_id: str, knock: bool = True, renew: bool = False) -> str:
        """Поставить (или продлить) расписание на свой сервер. renew — те же ключ, порты и ссылки, новые дни."""
        h = self._vps_find(vps_id)
        old = h.get("sched") or {}
        if renew and not old.get("key"):
            raise RuntimeError("Расписания на этом сервере ещё нет — сначала поставь его.")
        key = old["key"] if renew else schedule.new_key()
        uid = old["uid"] if renew else str(__import__("uuid").uuid4())
        pw = old["pw"] if renew else vps.xdns_password()
        knock = bool(old.get("knock")) if renew else bool(knock)
        script = vps.sched_script(key, uid, pw, knock=knock, renew=renew)
        result = self._vps_run(h, script, "Расписание не установилось", timeout=900.0)
        try:
            r = vps.parse_sched_result(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"Расписание не установилось: {exc}") from exc
        if renew and (r["ports"] != old.get("ports") or r["enc"] != old.get("enc")):
            raise RuntimeError("Расписание не продлилось: у сервера другие ключи — поставь его заново.")
        self._sched_drop_links(h)
        h["sched"] = {"key": key, "uid": uid, "pw": pw, "enc": r["enc"], "ports": r["ports"], "kp": r["kp"],
                      "until": r["until"], "knock": r["knock"], "ts": int(time.time()), "day": None, "links": []}
        self.save()
        if r["knock"]:
            self._sched_knock_host(h)
        self._sched_refresh(force=True)
        name = h.get("name", "")
        if renew and r["knock"]:
            self.log(f"Свой сервер «{name}»: расписание продлено — вид протокола меняется сам каждый день, порты открываются только после стука.")
        elif renew:
            self.log(f"Свой сервер «{name}»: расписание продлено — вид протокола меняется сам каждый день.")
        elif r["knock"]:
            self.log(f"Свой сервер «{name}»: расписание установлено — вид протокола меняется сам каждый день, порты открываются только после стука.")
        else:
            self.log(f"Свой сервер «{name}»: расписание установлено — вид протокола меняется сам каждый день.")
        self.notify("vps")
        return h.get("name", "")

    def sched_renew(self) -> str:
        """Кнопка «Продлить» в «!»: сервер, у которого расписание кончается раньше всех."""
        hosts = sorted(self._sched_hosts(), key=lambda h: int(h["sched"].get("until") or 0))
        if not hosts:
            raise RuntimeError("Расписания нет ни на одном своём сервере.")
        return self.vps_sched(hosts[0]["id"], renew=True)

    def _sched_drop_links(self, h: dict) -> None:
        old = set((h.get("sched") or {}).get("links") or [])
        if old:
            self.settings["manual_links"] = [x for x in self.settings.get("manual_links", []) if x not in old]

    def _sched_hosts(self) -> list[dict]:
        return [h for h in self.settings.get("vps_hosts") or [] if isinstance(h.get("sched"), dict) and h["sched"].get("key")]

    def _sched_refresh(self, force: bool = False) -> bool:
        """Ссылки расписания на сегодня (в полночь по серверу — 04:00 по Москве — меняются сами). Если подключение
        шло через вчерашнюю ссылку того же сервера — оно продолжается: сервер держит и вчерашний день; при следующем
        переподключении берётся сегодняшняя. True — ссылки поменялись."""
        changed = False
        for h in self._sched_hosts():
            sc = h["sched"]
            day = schedule.effective_day(sc)
            if not force and sc.get("day") == day and sc.get("links") \
                    and all(x in self.settings.get("manual_links", []) for x in sc["links"]):
                continue
            try:
                made = [link for _kind, link in schedule.links_for(sc, h.get("host", ""), h.get("name") or "VPS", day)]
            except (ValueError, KeyError, vps.VpsError) as exc:
                self.log(f"Расписание «{h.get('name', '')}»: ссылки не собрались ({exc}).")
                continue
            prev = [getattr(parse_link(x), "key", "") for x in sc.get("links") or []]
            self._sched_drop_links(h)
            saved = self.settings.setdefault("manual_links", [])
            saved.extend(x for x in made if x not in saved)
            sc["links"], sc["day"] = made, day
            changed = True
            # выбранный сервер — тот же вариант на сегодня (иначе выбор «потерялся» бы в полночь)
            last = self.settings.get("last_server_key") or ""
            if last and last in prev and prev.index(last) < len(made):
                self.settings["last_server_key"] = getattr(parse_link(made[prev.index(last)]), "key", last)
        if changed:
            self._rebuild_servers()
            self.save()
            self.notify("servers")
        return changed

    def _sched_host_of(self, server) -> dict | None:
        if not server:
            return None
        for h in self._sched_hosts():
            sc = h["sched"]
            ports = {p for slot in sc.get("ports") or [] for p in slot}
            if server.address == h.get("host") and int(getattr(server, "port", 0) or 0) in ports:
                return h
        return None

    def _sched_knock_host(self, h: dict) -> bool:
        sc = h.get("sched") or {}
        if not sc.get("knock") or not sc.get("kp"):
            return False
        bind = self._phys_ip if self.tun_active else ""
        ok = schedule.knock(h.get("host", ""), int(sc["kp"]), sc["key"], bind_ip=bind)
        sc["knocked"] = time.time()
        return ok

    def _sched_knock_all(self, force: bool = False) -> None:
        """Постучать ко всем своим серверам со стуком (перед проверкой и подключением; потом — раз в 2 ч)."""
        for h in self._sched_hosts():
            sc = h["sched"]
            if force or time.time() - float(sc.get("knocked") or 0) > schedule.KNOCK_EVERY:
                self._sched_knock_host(h)

    def _sched_problems(self) -> None:
        """Через ~год дни расписания кончаются — за месяц напоминаем «Продлить» (одна кнопка, ссылки те же)."""
        late = []
        for h in self._sched_hosts():
            left = int(h["sched"].get("until") or 0) - schedule.day_of()
            if left < schedule.RENEW_LEFT:
                late.append((h, left))
        if late:
            h, left = late[0]
            self.problem("sched_renew", f"Расписание сервера «{h.get('name', '')}» скоро закончится",
                         f"Дней осталось: {max(left, 0)}. После этого вид протокола перестанет меняться (сервер "
                         "оставит последний день).", where="Свой сервер",
                         fix="Нажми «Продлить» — ссылки и ключи останутся теми же.", action="sched_renew")
        else:
            self.resolve("sched_renew")

    def vps_proto(self, vps_id: str) -> str:
        """Свой протокол VEDOMYJ (эксперимент): шифрование VLESS + случайный диалект (pult/dialect.py) на отдельной
        службе своего сервера. 1.28 — три варианта (TCP, HTTP, UDP); «Авто» берёт тот, что работает в этой сети
        (через замёрзший TCP данные не идут — проверка «16 КБ» опускает его ниже). Повторный вызов — новый
        диалект и новые ключи (прежние ссылки заменяются)."""
        if not self.settings.get("exp_proto"):
            raise RuntimeError("Сначала включи эксперимент «Свой протокол» в профессиональных настройках.")
        h = self._vps_find(vps_id)
        dial, uid, pw = dialect.make(), str(__import__("uuid").uuid4()), vps.xdns_password()
        result = self._vps_run(h, vps.proto_script(dial, uid, pw), "Свой протокол не установился", timeout=600.0)
        name = f"{h.get('name') or 'VPS'} · {i18n.tr(dialect.NAME)}"
        try:
            res = vps.parse_proto_result(result)
            made = vps.make_proto_links(h["host"], res, uid, dial, pw, name)
        except vps.VpsError as exc:
            raise RuntimeError(f"Свой протокол не установился: {exc}") from exc
        names = {name + dialect.KIND_NAMES[k] for k in dialect.KINDS}
        old = [x for x in self.settings.get("manual_links", []) if x.startswith(("vless://", "hysteria2://"))
               and (links.parse_link(x) or Server(name="", protocol="")).name in names]
        if old:  # новый диалект: прежние ссылки больше не подходят
            self.settings["manual_links"] = [x for x in self.settings["manual_links"] if x not in old]
        h["proto"] = {"port": res["tcp"], "http": res["http"], "udp": res["udp"], "hop": res["hop"],
                      "https": res.get("https", 0), "quic": res.get("quic", 0), "ts": int(time.time())}
        self.save()
        self.add_servers("\n".join(link for _k, link in made))
        kinds = ", ".join(k.upper() for k, _l in made)
        self._vps_sub_after(h)
        self.log(f"Свой сервер «{h.get('name', '')}»: свой протокол установлен ({kinds}), он добавлен в свои серверы.")
        self.notify("vps")
        self.notify("servers")
        return name

    def vps_awg_device(self, vps_id: str, name: str) -> dict:
        """Ещё одно устройство в AmneziaWG своего сервера (роутер, телевизор, второй телефон): свой ключ."""
        from . import warp
        h = self._vps_find(vps_id)
        awg = h.get("awg") or {}
        if not awg.get("pub"):
            raise RuntimeError("Сначала установи AmneziaWG 2.0 на этот сервер.")
        peers = h.setdefault("awg_peers", [])
        if len(peers) >= self.VPS_AWG_DEVICES_MAX:
            raise RuntimeError("Слишком много устройств — сначала удали ненужные.")
        name = (name or "").strip()[:30] or i18n.tr("Роутер")
        priv, pub = warp.keypair()
        result = self._vps_run(h, vps.awg_peer_script(pub), "Устройство не добавлено")
        try:
            spub, port, n = vps.parse_awg_result(result)
        except vps.VpsError as exc:
            raise RuntimeError(f"Устройство не добавлено: {exc}") from exc
        conf = vps.awg_client_conf(h["host"], port, spub, priv, n, awg["params"], warp.DNS_YANDEX_I1)
        dev = {"id": secrets.token_hex(4), "name": name, "n": n, "ts": int(time.time()), "conf": conf}
        peers.append(dev)
        self.save()
        self.log(f"Свой сервер «{h.get('name', '')}»: добавлено устройство AmneziaWG «{name}».")
        self.notify("vps", awgdev="awgdev:" + dev["id"], name=name)
        return {"id": dev["id"], "name": name}

    def _vps_awg_dev(self, dev_id: str) -> dict | None:
        for h in self.settings.get("vps_hosts") or []:
            for d in h.get("awg_peers") or []:
                if d.get("id") == dev_id:
                    return d
        return None

    def vps_friend_remove(self, vps_id: str, friend_id: str) -> None:
        h = self._vps_find(vps_id)
        friend = next((f for f in h.get("friends") or [] if f["id"] == friend_id), None)
        if not friend:
            raise RuntimeError("Этот ключ уже удалён.")
        self._vps_run(h, vps.friend_script("remove", friend_id), "Ключ не удалён")
        h["friends"] = [f for f in h["friends"] if f["id"] != friend_id]
        self._vps_store_backup(h)
        self.save()
        self._vps_sub_after(h)  # его ссылка-подписка перестаёт отвечать
        self.log(f"Свой сервер «{h['name']}»: ключ «{friend.get('name', '')}» удалён — по нему больше не подключиться.")
        self.notify("vps")

    def vps_forget(self, vps_id: str) -> None:
        """Убрать сервер из списка программы (на самом сервере ничего не меняется). 1.35.1: забывается и его отпечаток
        в known_hosts — сервер переустановили, его добавляют заново, и ssh не отказывает «ключ сервера изменился»."""
        h = self._vps_find(vps_id)
        if not any(x.get("host") == h["host"] for x in self.settings["vps_hosts"] if x.get("id") != vps_id):
            vps.forget_hostkey(h["host"], int(h.get("port", 22)))
        self.settings["vps_hosts"] = [h for h in self.settings["vps_hosts"] if h.get("id") != vps_id]
        try:
            os.remove(self._vps_backup_path(h))
        except OSError:
            pass
        self.save()
        self.notify("vps")

    def _vps_friend(self, friend_id: str) -> dict | None:
        for h in self.settings.get("vps_hosts") or []:
            for f in h.get("friends") or []:
                if f["id"] == friend_id:
                    return f
        return None

    # ---------- раздача VPN по Wi-Fi ----------

    def _hotspot_credentials(self) -> tuple[str, str]:
        s = self.settings
        if not s.get("hotspot_ssid") or not s.get("hotspot_pass"):
            alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
            s["hotspot_ssid"] = "Pult-" + "".join(secrets.choice("23456789") for _ in range(4))
            s["hotspot_pass"] = "".join(secrets.choice(alphabet) for _ in range(10))
            self.save()
        return s["hotspot_ssid"], s["hotspot_pass"]

    def hotspot_start(self) -> dict:
        ssid, password = self._hotspot_credentials()
        self.progress("Включаю раздачу Wi-Fi")
        try:
            r = hotspot.run("start", ssid, password, tun.ADAPTER if self.tun_active else "")
        except hotspot.HotspotError as exc:
            self.hotspot.update(on=False, error=str(exc))
            self.notify("status")
            raise RuntimeError(f"Раздача не включилась: {exc}") from exc
        self.hotspot.update(r, error="")
        if r["via_tun"]:
            self.log(f"Раздача Wi-Fi включена: сеть «{ssid}». Подключённые устройства идут через VPN.")
        else:
            self.log(f"Раздача Wi-Fi включена: сеть «{ssid}». Чтобы устройства шли через VPN без настроек, "
                     "включи режим TUN.")
        self.notify("status")
        return self.hotspot

    def hotspot_stop(self) -> None:
        self.progress("Выключаю раздачу Wi-Fi")
        try:
            hotspot.run("stop")
        except hotspot.HotspotError as exc:
            self.log(f"Раздача: {exc}")
        self.hotspot.update(on=False, clients=0, via_tun=False)
        self.log("Раздача Wi-Fi выключена.")
        self.notify("status")

    def _hotspot_restart(self) -> None:
        try:
            ssid, password = self._hotspot_credentials()
            r = hotspot.run("start", ssid, password, tun.ADAPTER if self.tun_active else "")
            self.hotspot.update(r, error="")
        except hotspot.HotspotError as exc:
            self.hotspot.update(on=False, error=str(exc))
            self.log(f"Раздача: {exc}")
        self.notify("status")

    def hotspot_state(self) -> dict:
        s = self.settings
        return dict(self.hotspot, ssid=s.get("hotspot_ssid", ""), password=s.get("hotspot_pass", ""),
                    supported=hotspot.IS_WINDOWS, error=i18n.tr(self.hotspot.get("error", "")))

    def share_items(self) -> list[dict]:
        """Что можно показать QR-кодом для телефона. Сами ссылки сюда не входят — только названия."""
        items = [{"id": "sub:" + m["id"], "kind": "sub", "name": self.sub_name(m)}
                 for m in self.settings["subscriptions"]]
        srv = self.current if self.connected else self.best()
        if srv and srv.link:
            items.append({"id": "srv:" + srv.key, "kind": "server", "name": countries.detect(srv.name)[1]})
        for h in self.settings.get("vps_hosts") or []:
            for f in h.get("friends") or []:
                items.append({"id": "friend:" + f["id"], "kind": "friend", "name": f.get("name", ""),
                              "server": h.get("name", "")})
            for d in h.get("awg_peers") or []:
                items.append({"id": "awgdev:" + d["id"], "kind": "awgdev", "name": d.get("name", ""),
                              "server": h.get("name", "")})
        if self.own_warp():
            items.append({"id": "warp", "kind": "warp", "name": "WARP"})
        lan = netutil.lan_ip() if self.settings.get("allow_lan") else ""
        items.append({"id": "tg_lan", "kind": "telegram", "name": "Telegram", "ready": bool(lan)})
        return items

    def share_alt(self, item_id: str) -> str:
        """1.39.3: у друга с подпиской есть два вида — короткая ссылка и прежний длинный ключ. → id другого вида или ""."""
        if item_id.startswith("friend:"):
            f = self._vps_friend(item_id[7:])
            if f and f.get("sub") and f.get("links") and self.share_text(item_id) != f["links"][0]:
                return "friendlong:" + item_id[7:]
        elif item_id.startswith("friendlong:"):
            return "friend:" + item_id[11:]
        return ""

    def share_text(self, item_id: str) -> str:
        """Текст для QR-кода: ссылка на подписку, ссылка на сервер или прокси Telegram через этот компьютер."""
        if item_id.startswith("sub:"):
            meta = next((m for m in self.settings["subscriptions"] if m["id"] == item_id[4:]), None)
            if meta:
                return meta["url"]
        elif item_id.startswith("srv:"):
            srv = self.find(item_id[4:])
            if srv and srv.link:
                return srv.link
        elif item_id.startswith("friend:"):
            friend = self._vps_friend(item_id[7:])
            host = next((h for h in self.settings.get("vps_hosts") or [] if friend in (h.get("friends") or [])), None)
            if friend and friend.get("sub") and host and (host.get("sub") or {}).get("me"):
                # 1.39.3: короткая ссылка-подписка — обновляется у друга сама
                return self._vps_sub_link(host, friend["sub"])
            if friend and friend.get("links"):
                return friend["links"][0]
        elif item_id.startswith("friendlong:"):
            friend = self._vps_friend(item_id[11:])
            if friend and friend.get("links"):
                return friend["links"][0]
        elif item_id.startswith("vpssubkey:"):  # 1.39.3: всегда ключ Enigma (QR рядом с ним в окне)
            h = self._vps_find(item_id[10:])
            sub = h.get("sub") or {}
            if sub.get("me") and sub.get("pin"):
                return vps.enigma_key(h["host"], sub.get("pin_port", vps.SUB_PIN_PORT), sub["me"], sub["pin"])
        elif item_id.startswith("vpssub:"):
            h = self._vps_find(item_id[7:])
            if (h.get("sub") or {}).get("me"):
                return self._vps_sub_link(h, h["sub"]["me"])
        elif item_id == "warp":
            return self.warp_share_text()
        elif item_id.startswith("awgdev:"):
            dev = self._vps_awg_dev(item_id[7:])
            if dev and dev.get("conf"):
                return dev["conf"]
        elif item_id == "wifi":
            ssid, password = self._hotspot_credentials()
            return hotspot.wifi_qr_text(ssid, password)
        elif item_id == "tg_lan":
            lan = netutil.lan_ip() if self.settings.get("allow_lan") else ""
            if not lan:
                raise RuntimeError("Сначала включи «Доступ из домашней сети» в «Данных для подключения».")
            s = self.settings
            link = f"tg://socks?server={lan}&port={s['lan_socks_port']}"
            if s.get("lan_auth", True) and s.get("lan_pass"):
                link += f"&user={quote(s.get('lan_user') or 'pult')}&pass={quote(s['lan_pass'])}"
            return link
        raise RuntimeError("Нечего показать: подписка или сервер не найдены.")

    # ---------- белые списки ----------

    WL_NAME = re.compile(r"бел\w*\s*спис|white\s*-?\s*list|\bБС\b|\bWL\b", re.I)

    def is_wl_server(self, srv: Server) -> bool:
        """Сервер для белых списков: так назван в подписке или уже работал, когда они были включены."""
        return bool(self.WL_NAME.search(srv.name or "") or (srv.result or {}).get("whitelist"))

    def _wl_net(self) -> str:
        return self._net_id(cached_only=True) or "any"

    def wl_first(self) -> bool:
        """Отдавать приоритет серверам для белых списков: галочка «Белые списки» или списки замечены сами
        (если человек не снял галочку в этой сети)."""
        if self.settings.get("wl_priority"):
            return True
        if not self.whitelist_mode:
            return False
        return (self.settings.get("wl_muted") or "") != self._wl_net()

    def wl_state(self) -> dict:
        n = sum(1 for s in self.servers if s.supported and not s.stub and self.is_wl_server(s))
        return {"on": self.wl_first(), "manual": bool(self.settings.get("wl_priority")), "auto": self.whitelist_mode,
                "muted": self.whitelist_mode and not self.wl_first(), "servers": n}

    def wl_set(self, on: bool) -> Server | None:
        """Галочка «Белые списки». Возвращает сервер, на который стоит перейти (или None)."""
        s = self.settings
        if on:
            s["wl_priority"], s["wl_muted"] = True, ""
            self.log("Белые списки: сначала серверы для их обхода.")
        else:
            s["wl_priority"] = False
            s["wl_muted"] = self._wl_net() if self.whitelist_mode else ""
            self.log("Белые списки: обычный выбор серверов."
                     + (" Пока не сменится сеть, сама галочка не включится." if self.whitelist_mode else ""))
        self.save()
        self.notify("settings")
        if not self.connected or self.method() != "auto" or not self.current:
            return None
        best = self.best()
        if best and best.key != self.current.key and (on or not self.is_wl_server(best)):
            return best
        return None

    def _check_whitelist(self) -> bool:
        if not self.settings.get("whitelist_auto", True):
            return False
        state = services.whitelist_probe(self._direct_http())
        was = self.whitelist_mode
        self.whitelist_mode = state == "whitelist"
        if self.whitelist_mode and not was:
            self.log("Похоже, включены белые списки: открываются только разрешённые сайты. "
                     "Переключаюсь на сервер, который их обходит.")
            self.problem("whitelist", "Включены белые списки", "Мобильный интернет пускает только на разрешённые сайты.",
                         where="Интернет", fix="Программа сама работает через подходящий сервер. Делать ничего не нужно.")
        elif was and not self.whitelist_mode:
            self.log("Белые списки отключились — интернет снова открыт полностью.")
            self.resolve("whitelist")
        self.notify("status")
        return self.whitelist_mode

    def _whitelist_watch(self) -> None:
        """Пока включены белые списки, раз в 5 минут смотрим, не отключились ли они; тогда возвращаемся к лучшему."""
        try:
            if self._check_whitelist() or not self.settings.get("autopilot") or self.is_busy():
                return
            self.run_task("Автопилот: возвращаюсь к лучшему серверу", self._back_to_best)
        except Exception as exc:
            self.log(f"Проверка белых списков: {exc}")

    def _back_to_best(self) -> None:
        if not self.may_apply():
            self.deny_note("возвращаюсь к лучшему серверу", "идут данные — текущий сервер работает")
            return
        if self.servers and self.test_all():
            best = self.best()
            if best and self.connected and (not self.current or best.key != self.current.key) and self._switch_to(best):
                self.log(f"Автопилот: переключился на {best.name}.")

    def failover(self, reason: str) -> None:
        """Текущий сервер перестал работать: лестница способов (ladder.py) — пока не пойдут данные.
        Ничего не помогло — честно показать, что работает напрямую, и попробовать снова позже (без петли)."""
        why_not = self.may_switch(reason)
        if why_not:
            self.deny_note("меняю сервер", why_not)
            return
        self.note_auto_switch()
        self.log(f"Автопилот: {reason}. Ищу рабочий способ.")
        self._lane.why = reason  # причина попадёт в журнал подключения у каждого переключения
        current_key = self.current.key if self.current else ""
        self._check_whitelist()
        wl = self.wl_first()  # белые списки замечены сами или включена галочка «Белые списки»
        if self.current:
            self.current.result = dict(self.current.result or {}, ok=False, status="перестал отвечать",
                                       error=reason, tested_at=time.time())
            self._on_result(self.current)
        if wl:  # шаг 9: при белых списках обычные серверы всё равно недоступны — сразу подходящие
            backups = [s for s in self.ranked_pool() if s.key != current_key and self.is_wl_server(s)]
            backups += [s for s in self.servers if self.is_wl_server(s) and s.supported and s.key != current_key
                        and s not in backups]
            for srv in backups[:4]:
                self.check_stop()
                if self._switch_to(srv):
                    self.log(f"Автопилот: переключился на {srv.name}.")
                    self._ladder_success(srv, "белые списки")
                    return
        if self.ladder(reason):
            return
        # быстрые способы не помогли (обычно это 10–20 секунд) — сразу показать, что происходит
        self._searching_more(reason)
        # всё ещё шаг 6: проверяем все серверы заново (с маскировкой и другими отпечатками) и берём лучший
        self.check_stop()
        self.ladder_step = "проверка всех серверов"
        if self.servers and self.test_all([s for s in self.servers if s.key != current_key]):
            best = self.best()
            if best and self._switch_to(best):
                self.log(f"Автопилот: переключился на {best.name}.")
                self._ladder_success(best, "другой сервер")
                return
        # серверы могли забанить — обновляем подписки и пробуем снова
        if self.settings["subscriptions"]:
            self.log("Автопилот: запасные серверы не отвечают — обновляю подписки.")
            self.ladder_step = "обновление подписок"
            try:
                self.update_subscription()
            except Cancelled:
                raise
            except Exception as exc:
                self.log(f"Автопилот: подписка не обновилась — {exc}")
            if self.servers and self.test_all():
                best = self.best()
                if best and self._switch_to(best):
                    self.log(f"Автопилот: переключился на {best.name}.")
                    self._ladder_success(best, "другой сервер")
                    return
        # последний шаг: свой бесплатный WARP во встроенном ядре (warpauto.py), пока серверы не оживут
        self.check_stop()
        if self._warp_fallback(reason):
            return
        self._nothing_works(reason)

    def _switch_to(self, srv: Server) -> bool:
        """Переключение на другой сервер с проверкой, что через него всё работает."""
        try:
            if not (self.connected and self._hot_swap(srv)):
                self.connect(srv)
        except Exception as exc:
            self.log(f"Не удалось подключиться: {exc}")
            return False
        r = netutil.http_ping(self.settings["ping_host"], self.settings["ping_path"], self.ports.get("health"),
                              rounds=2, timeout=6)
        if r["ok"]:
            d = self._data_ok()  # пинг прошёл — а идут ли данные? («подключено, но пусто»)
            if not d["ok"]:
                self.log(f"«{srv.name}»: пинг есть, а данные не идут ({d['error']}).")
                srv.result = dict(srv.result or {}, ok=False, status="нет данных", error=d["error"],
                                  tested_at=time.time())
                self._on_result(srv)
                return False
            self.live["ping"] = r["ping_ms"]
            self.live["weak"] = False
            self._ping_failures = 0
            self.notify("live")
            return True
        srv.result = dict(srv.result or {}, ok=False, status="не отвечает", error=r["error"], tested_at=time.time())
        self._on_result(srv)
        return False

    def _hot_swap(self, srv: Server) -> bool:
        """Замена сервера на лету через API ядра — без перезапуска, соединения напрямую не рвутся.
        Если не получилось, вызывающий просто переподключится обычным способом."""
        if not self._hotswap_ok or not self.current or not srv.supported \
                or "wireguard" in (srv.protocol, self.current.protocol):
            return False  # WARP: нужен встроенный DNS ядра — только полный перезапуск с новыми настройками
        if self.paths.exe_for(srv) != self.proc.exe or not self.proc.alive():
            return False  # нужно другое ядро — только перезапуск
        if "singbox" in (srv.engine, self.current.engine) or srv.engine == "awg":
            return False  # серверу через мост sing-box нужен свой вход в мосте — только перезапуск
        pinned = {r.get("server") for r in (self.settings.get("routes") or {}).values() if r.get("via") == "server"}
        if pinned & {self.current.key, srv.key}:
            return False  # к старому или новому серверу привязан свой маршрут — правила нужно пересобрать
        ver = self._version_for(self.proc.exe)
        old_tags = list(self._proxy_tags) or [o["tag"] for o in xray.tagged_outbounds(self.current, "proxy")]
        tmp = os.path.join(self.paths.data_dir, "hotswap.json")
        with open(tmp, "w", encoding="utf-8") as f:
            obs = xray.proxy_outbounds(srv, "proxy", self._use_mask(srv), ver, self.tun_bind)
            json.dump({"outbounds": obs}, f, ensure_ascii=False)
        removed = xray.api_command(self.paths, self.ports["api"], ["rmo", *old_tags], exe=self.proc.exe)
        added = removed and xray.api_command(self.paths, self.ports["api"], ["ado", tmp], exe=self.proc.exe)
        if not added:
            self._hotswap_ok = False  # эта версия ядра не умеет — дальше переподключаемся обычным способом
            return False
        self._proxy_tags = [o["tag"] for o in obs]
        prev = self.current
        with self._conn_lock:
            self.current = srv
            self.settings["last_server_key"] = srv.key
        self.resolve("server_down", "no_working")
        self.log(f"Подключено: {srv.name}. Режим: {routing.MODES.get(self.settings.get('mode'), '')}.")
        self._journal("hotswap" if prev and prev.key != srv.key else "reconnect", srv)
        self.notify("status")
        threading.Thread(target=self._refresh_exit, daemon=True).start()
        return True

    def _standby_check(self) -> None:
        """Тихо проверяет пару запасных серверов, чтобы при сбое переключиться мгновенно."""
        if self.is_busy() or not self._busy.acquire(blocking=False):
            return
        try:
            current_key = self.current.key if self.current else ""
            backups = [s for s in self.ranked_pool() if s.key != current_key][:3]
            if backups:
                tester.test_servers(self.paths, backups, self.settings["ping_host"], self.settings["ping_path"],
                                    self._on_result, self.task_stop(), lambda *_: None)
        except Exception:
            pass
        finally:
            self._busy.release()

    # Фоновые проверки. Правило: пока всё работает, программа почти ничего не делает —
    # не запускает других программ и не дёргает сеть без нужды (каждый запуск на Windows проверяет антивирус).
    STATS_EVERY_UI = 2       # скорость в открытом окне — раз в 2 с (чтение по HTTP, без запуска процессов)
    STATS_EVERY_BG = 5       # окно закрыто — раз в 5 с (нужно, чтобы заметить, что данные перестали идти)
    STATS_EVERY_OLD = 10     # старое ядро без страницы метрик: каждый опрос — запуск xray.exe, поэтому реже
    HEALTH_EVERY = 20        # проверка связи, когда всё хорошо (была каждые 5 с)
    HEALTH_RECHECK = 5       # после неудачи — перепроверка через 5 с: обрыв подтверждается быстро
    HEALTH_RX_FRESH = 10     # с сервера приходили данные за последние 10 с — он жив, проверку пропускаем
    HEALTH_PING_MAX_AGE = 60  # но пинг в окне обновляем хотя бы раз в минуту
    NET_POLL_EVERY = 600     # запасной опрос сети; обычно смену сети сообщает сама Windows
    LOG_TAIL_UI, LOG_TAIL_BG = 2, 5  # журнал соединений ядра — раз в 2 с при открытом окне, иначе раз в 5 с

    def _monitor_loop(self) -> None:
        tick = 0
        netwatch.start(self._net_event)  # смена сети — событием от Windows, а не опросом каждые 15 с
        while not self._closing:
            time.sleep(1)
            tick += 1
            try:
                self._monitor_tick(tick)
            except Exception as exc:
                self.log(f"Монитор: {exc}")
                if errorlog.is_bug(exc):
                    self.errors.record_exc(exc, "монитор")

    _mono = staticmethod(time.monotonic)  # часы монитора (самопроверка подменяет, чтобы «прокрутить» время)

    def _monitor_tick(self, tick: int) -> None:
        """Одна секунда монитора. Отдельно от цикла — чтобы самопроверка могла «прокрутить» 10 минут за секунду."""
        ui = self.ui_clients > 0
        if tick % 60 == 30 and self._sched_hosts():  # 1.38: новый день расписания, стук раз в 2 ч, «Продлить»
            try:
                self._sched_refresh()
                self._sched_knock_all()
                self._sched_problems()
            except Exception as exc:  # noqa: BLE001
                self.log(f"Расписание: {exc}")
        if not self.connected:
            # запасные проверяем через минуту после подключения (не в первые секунды), потом раз в 10 минут
            self._standby_at = time.time() - 540
        if self.connected:
            if tick % (self.LOG_TAIL_UI if ui else self.LOG_TAIL_BG) == 0:
                self._tail_access_log()
            metrics = self.ports.get("metrics") and self._metrics_fail < self.METRICS_GIVE_UP
            every = (self.STATS_EVERY_UI if ui else self.STATS_EVERY_BG) if metrics else \
                (2 if ui else self.STATS_EVERY_OLD)
            if tick % every == 0:
                self._poll_stats()
            self._health_tick()
            if tick % 300 == 0:
                self._refresh_exit()
            if tick % 3600 == 30:
                self._sub_alerts()
            if tick % 30 == 0:
                self._check_system_proxy()
            if self.settings.get("autopilot") and time.time() - self._standby_at > 600:
                self._standby_at = time.time()
                threading.Thread(target=self._standby_check, daemon=True).start()
            if self.accel_core and not self.proc.alive() and not self._connecting():
                self.log("Ускорение без VPN: движок остановился — запускаю снова.")
                self.accel_core = False
                if self._accel_fail < 3 and not self.conn_busy():
                    self.run_task("Ускорение без VPN", self._accel_core_sync, lane="conn")
            if not self.proc.alive() and self.connected and not self._connecting():
                note = self._death_note(self.proc)
                self.log("Ядро Xray неожиданно остановилось: " + note.replace("\n", " | "))
                self.problem("core_crash", "Ядро Xray неожиданно остановилось", note, where="Подключение",
                             fix="Программа переподключится сама. Если повторяется — обнови ядро.")
                if self.tun_active == "xray":
                    self._tun_failed("xray", "ядро в режиме TUN остановилось")
                if self.current and not self.conn_busy():
                    self.run_task("Переподключение", self._recover, self.current, lane="conn")
            elif self.tun_active in ("singbox", "tun2proxy") and self.connected and not self._connecting() \
                    and not self.tun_proc.alive():  # во время переподключения движок перезапускается — это не падение
                engine = self.tun_active
                # 1.36.3: одно падение — одна запись. Раньше, пока шла другая задача (автонастройка), переподключение
                # не начиналось, и каждую секунду писалось «неожиданно остановился» и «час его не использую».
                if not self._tun_death_seen:
                    self._tun_death_seen = True
                    note = self.tun_proc.death_note()
                    self.log(f"Режим TUN ({tun.ENGINE_NAMES[engine]}) неожиданно остановился: {note.replace(chr(10), ' | ')}.")
                    self._tun_sig = None
                    self._tun_failed(engine, "движок остановился: " + note.splitlines()[-1][:200])
                if self.current and not self.is_busy():
                    self.run_task("Переподключение", self._tun_reconnect, self.current)
            elif self._tun_death_seen and (not self.tun_active or self.tun_proc.alive()):
                self._tun_death_seen = False
        if self.awg_active and tick % 5 == 2:
            self.awg_watch()
        if self.awg_active and tick % self.WARP_HEALTH_EVERY == 33:
            self._warp_health()
        self._deferred_tick()
        self._guard_tick()
        self.collect_tick(tick)
        if tick == protect.SAFE_OK_AFTER:
            self.safe_start_ok()
        self._kill_watch()
        self._warp_revive_tick()
        self._vpn_timer()
        if self._net_due(tick):
            self._net_watch()
        if tick % 600 == 20:  # раз в 10 минут — есть ли в «Загрузках» файл обновления или списков (список файлов)
            threading.Thread(target=self.update_file_scan, daemon=True).start()
            threading.Thread(target=self.geo_file_scan, daemon=True).start()
        if tick % 3600 == 90:
            threading.Thread(target=self._clock_check, daemon=True).start()
        if tick % 1800 == 45 and self.conflicts_on:  # 1.35: чужой обход и другие VPN — через 45 с после запуска и раз в 30 мин
            threading.Thread(target=self._conflicts_quiet, daemon=True).start()
        if tick % 21600 == 240 and self.settings.get("cert_watch", True):
            threading.Thread(target=self._cert_watch, daemon=True).start()
        if tick % 300 == 60 and self.whitelist_mode:
            threading.Thread(target=self._whitelist_watch, daemon=True).start()
        if tick % 300 == 150 and self.dpi_mode and not self._dpi_watching:
            threading.Thread(target=self._dpi_watch, daemon=True).start()
        if tick % 60 == 0:
            self._auto_update_check()
        if tick % 10800 == 7200 and self.connected and self.settings.get("multi_enabled", True) \
                and not self.is_busy():
            self.run_task("Мультисервер: проверяю сервисы", self.check_services)
        if tick % 3600 == 5:
            self._check_files()

    # ---------- проверка связи ----------

    def _health_tick(self) -> None:
        """Пора ли проверять связь. Проверка идёт в своём потоке — монитор не ждёт её до 6 секунд."""
        now = self._mono()
        if self._health_running:
            return
        wait = self.HEALTH_RECHECK if self._ping_failures else self.HEALTH_EVERY
        if now - self._health_at < wait:
            return
        self._health_at = now
        if not self._ping_failures and now - self._rx_at < self.HEALTH_RX_FRESH \
                and now - self._ping_at < self.HEALTH_PING_MAX_AGE:
            return  # с сервера идут данные — он жив; лишний запрос не нужен
        self._health_running = True

        def run():
            try:
                self._health_check()
            except Exception as exc:
                self.log(f"Проверка связи: {exc}")
            finally:
                self._health_running = False
        threading.Thread(target=run, daemon=True).start()

    # ---------- смена сети ----------

    def _net_event(self) -> None:
        """Windows сообщила о смене адресов (другая сеть, переподключение Wi-Fi, кабель)."""
        self._net_event_at = self._mono()

    def _net_due(self, tick: int) -> bool:
        if tick == 3:
            return True  # первая проверка — сразу после запуска
        ev = self._net_event_at
        if ev and self._mono() - ev >= 2:  # пара секунд — пока сеть договорится об адресе
            self._net_event_at = 0.0
            return True
        every = self.NET_POLL_EVERY if netwatch.active() else 15
        return tick % every == 3

    def _kill_watch(self) -> None:
        """Kill switch: каждые 20 секунд пробуем подключиться снова."""
        if self.kill_on and time.time() - self._kill_at > 20 and not self.conn_busy():
            self._kill_at = time.time()
            self.run_task("Переподключение", self._kill_retry, lane="conn")

    def _check_system_proxy(self) -> None:
        """Другая программа могла забрать системный прокси — тогда браузеры пойдут мимо программы."""
        if not self.settings.get("system_proxy") or not self.settings.get("proxy_backup_port") or self.tun_active:
            return
        if sysproxy.is_ours(self.ports.get("http", 0)):
            self.resolve("proxy_hijack")
        elif sysproxy.IS_WINDOWS:
            self.problem("proxy_hijack", "Системный прокси Windows перехватила другая программа",
                         "Браузеры и Telegram сейчас идут мимо программы.", where="Параметры Windows → Прокси",
                         fix="Закрой другой VPN-клиент и переподключись в программе.")

    def _check_files(self) -> None:
        age = self.paths.geo_age_days()
        if age is not None and age > 30:
            self.problem("geo_old", "Списки заблокированных сайтов устарели", f"{int(age)} дн.",
                         where="Обновления", fix="Нажми «Обновить списки».")
        if not self.paths.xray_exists():
            if self.settings.get("xray_seen"):
                # было и пропало само — почти всегда это антивирус (карантин)
                self.problem("xray_missing", "Ядро Xray пропало — похоже, его удалил антивирус", where="Обновления",
                             fix="Добавь папку программы в исключения антивируса (или верни файл из карантина) "
                                 "и нажми «Обновить ядро».", level="error")
            else:
                self.problem("xray_missing", "Ядро Xray не скачано", where="Обновления",
                             fix="Нажми «Обновить ядро» или «Автонастройка».")
        else:
            if not self.settings.get("xray_seen"):
                self.settings["xray_seen"] = True
            self.resolve("xray_missing")

    METRICS_GIVE_UP = 5  # столько неудач подряд — ядро не умеет страницу метрик, дальше по-старому

    def _read_stats(self) -> dict:
        """Счётчики трафика ядра. Обычно — по HTTP со страницы метрик (без запуска процессов);
        старое ядро без неё — через «xray api statsquery»."""
        port = self.ports.get("metrics")
        if port and self._metrics_fail < self.METRICS_GIVE_UP:
            try:
                stats = xray.query_metrics(port)
                self._metrics_fail = 0
                return self._metrics_cross(stats)
            except Exception:
                self._metrics_fail += 1
                if self._metrics_fail < self.METRICS_GIVE_UP:
                    raise  # ядро могло ещё не подняться — следующий опрос попробует снова
                self.log("Ядро не отдаёт страницу метрик — скорость читаю по-старому (запуском xray.exe).")
        return xray.query_stats(self.paths, self.ports["api"], exe=self.proc.exe)

    METRICS_EMPTY_CHECK = 15  # столько опросов подряд без единого байта — один раз сверяемся старым способом

    def _metrics_cross(self, stats: dict) -> dict:
        """1.35.2: на одном компьютере страница метрик Xray 26.11.9 отвечала, но без счётчиков трафика — скорость
        была нулевой, а сторож данных видел «тишину». Если страница долго показывает ноль, один раз за запуск ядра
        спрашиваем «xray api statsquery»: видит трафик — дальше читаем им."""
        if any(v for b in stats.values() for v in b.values()):
            self._metrics_empty = 0
            return stats
        self._metrics_empty += 1
        if self._metrics_crossed or self._metrics_empty < self.METRICS_EMPTY_CHECK or not self.ports.get("api"):
            return stats
        self._metrics_crossed = True
        try:
            old = xray.query_stats(self.paths, self.ports["api"], exe=self.proc.exe)
        except Exception:
            return stats
        if any(v for b in old.values() for v in b.values()):
            self._metrics_fail = self.METRICS_GIVE_UP
            self.log("Страница метрик ядра не считает трафик — скорость читаю по-старому (запуском xray.exe).")
            return old
        return stats

    def _poll_stats(self) -> None:
        try:
            stats = self._read_stats()
        except Exception:
            return
        now = self._mono()
        prev = self._stats_prev
        self._stats_prev = (now, stats)
        if not prev:
            return
        dt = max(now - prev[0], 0.1)
        not_vpn = ("direct", "block", "api", "dns-out", "byedpi")

        def delta(tags, way):
            return sum(max(stats.get(t, {}).get(way, 0) - prev[1].get(t, {}).get(way, 0), 0) for t in tags)
        vpn_tags = [t for t in stats if t not in not_vpn]  # основной, запасной, свои серверы и прокси
        moved = {}
        for key, tags in (("proxy", vpn_tags), ("direct", ["direct"])):
            down, up = delta(tags, "downlink"), delta(tags, "uplink")
            self.live[f"{key}_down"] = down / dt
            self.live[f"{key}_up"] = up / dt
            moved[key] = down + up
        self.live["main_down"] = delta(["proxy"], "downlink") / dt  # только основной сервер (без запасного)
        if delta(vpn_tags, "downlink") > 2048:
            self._rx_at = now  # с сервера пришли данные — он жив (проверку связи можно пропустить)
        if self.connected:
            self._data_watch(delta(vpn_tags, "uplink"), delta(vpn_tags, "downlink"), now)
        self._count_traffic(moved.get("proxy", 0), moved.get("direct", 0))
        self.notify("live")

    def _count_traffic(self, vpn: int, direct: int) -> None:
        """Сколько прошло через VPN и напрямую — по дням (для «Сегодня» и «За месяц»)."""
        if vpn <= 0 and direct <= 0:
            return
        days = self.settings.setdefault("traffic_days", {})
        day = days.setdefault(time.strftime("%Y-%m-%d"), {"vpn": 0, "direct": 0})
        day["vpn"] += int(vpn)
        day["direct"] += int(direct)
        if len(days) > 62:
            for k in sorted(days)[:-62]:
                days.pop(k, None)
        self._traffic_dirty += 1
        if self._traffic_dirty >= 60:  # раз в пару минут, а не при каждом опросе
            self._traffic_dirty = 0
            self.save()

    def traffic_totals(self) -> dict:
        days = self.settings.get("traffic_days") or {}
        today = days.get(time.strftime("%Y-%m-%d"), {"vpn": 0, "direct": 0})
        month = time.strftime("%Y-%m")
        m = {"vpn": 0, "direct": 0}
        for k, v in days.items():
            if k.startswith(month):
                m["vpn"] += v.get("vpn", 0)
                m["direct"] += v.get("direct", 0)
        return {"today": today, "month": m}

    BUSY_TRAFFIC = 300 * 1024  # байт/с через VPN: при такой нагрузке медленный ответ — из-за самого человека

    def _vpn_busy(self) -> bool:
        """Через VPN сейчас идёт заметный трафик (видео, загрузка)."""
        return (self.live.get("proxy_down") or 0) + (self.live.get("proxy_up") or 0) > self.BUSY_TRAFFIC

    def _health_check(self) -> None:
        # один запрос (было три): проверка идёт реже и только когда с сервера не приходят данные
        r = netutil.http_ping(self.settings["ping_host"], self.settings["ping_path"], self.ports.get("health"),
                              rounds=1, timeout=6)
        busy = self._vpn_busy()
        if not r["ok"] and (self.live.get("main_down") or 0) > 50 * 1024:
            # данные через сервер идут — значит, он жив: проверка просто не пробилась сквозь загрузку
            r = dict(r, ok=True, ping_ms=None, delay_ms=None)
        if self.current and time.time() - self._hist_at > 600:  # в историю качества — раз в 10 минут
            self._hist_at = time.time()
            self._note_quality(self.current.key, bool(r["ok"]))
        if r["ok"]:
            self._ping_failures = 0
            self.live["weak"] = False
            if r["ping_ms"] is not None:
                self.live["ping"] = r["ping_ms"]
                self._ping_at = self._mono()
            if self.current and not self._way_saving and not self._way_saved and time.time() - self._remember_at > 300 \
                    and self.settings.get("net_memory", True) and not self.conn_busy():
                self._way_saving = True  # запомнить сервер и способ для этой сети (если данные идут), не чаще раза в 5 мин
                self._remember_at = time.time()
                threading.Thread(target=self._remember_current, daemon=True).start()
            # медленно под нагрузкой — не повод менять сервер: смена оборвала бы видео и загрузки
            self._slow_count = self._slow_count + 1 if (r["delay_ms"] or 0) > 3000 and not busy else 0
            self.resolve("server_down")
        else:
            self._ping_failures += 1
            if self._ping_failures >= 2:  # одна неудачная проверка — ещё не беда (потерялся пакет): кнопка жёлтая
                self.live["ping"] = None  # только когда сервер не ответил два раза подряд
                self.live["weak"] = True
            if self._tun_broken_check():
                return
            if self._ping_failures >= 2:
                self.problem("server_down", "Сервер не отвечает", r["error"],
                             where=self.current.name if self.current else "",
                             fix="Автопилот переключит на другой сервер. Если он выключен — выбери сервер вручную.")
        self.notify("live")
        need = self._ping_failures >= 2 or self._slow_count >= 3
        if need and self.data_flowing():
            # проверка не прошла, а данные с сервера приходят — он работает (диспетчер, правило 1)
            self._ping_failures = 0
            self._slow_count = 0
            self.live["weak"] = False
            self.notify("live")
            return
        if need and self.settings.get("autopilot") and not self.conn_busy() and time.time() >= self._ladder_next:
            # в очереди подключения: долгая фоновая задача (скачивание, проверка) не задерживает переход
            reason = "сервер перестал отвечать" if self._ping_failures >= 2 else "сервер стал очень медленным"
            why_not = self.may_switch(reason)
            if why_not:  # например, тишина ещё меньше 30 с — перепроверка через 5 с, счётчики не сбрасываем
                self.deny_note("меняю сервер", why_not)
                return
            self._ping_failures = 0
            self._slow_count = 0
            self.run_task("Автопилот: поиск рабочего сервера", self.failover, reason, lane="conn")

    # ---------- умные уведомления ----------

    def tell(self, text: str) -> None:
        """Короткое сообщение о том, что программа сделала сама: в окне — всплывающим, в фоне — у значка в трее."""
        if not self.settings.get("smart_notices", True):
            return
        self.notify("info", text=text)
        self.tray_queue.append(("Enigma", i18n.tr(text) if self.settings.get("lang") == "en" else text))

    # ---------- VPN на время ----------

    def connect_for(self, minutes: int) -> None:
        """Включить VPN на время: через minutes минут программа сама его выключит."""
        minutes = max(5, min(int(minutes), 24 * 60))
        if not self.connected:
            srv = self.best() or self.find(self.settings.get("last_server_key", ""))
            if not srv:
                raise RuntimeError("Сначала добавь подписку или нажми «Автонастройка».")
            self.connect(srv)
        self.vpn_until = time.time() + minutes * 60
        self.log(f"VPN включён на {minutes} мин — потом выключится сам.")
        self.notify("status")

    def _vpn_timer(self) -> None:
        if self.vpn_until and time.time() >= self.vpn_until:
            self.vpn_until = 0.0
            if self.connected and not self.conn_busy():
                self.log("Время VPN вышло — выключаю.")
                self.tell("Время VPN вышло — VPN выключен.")
                self.run_task("Отключаюсь", self.disconnect, lane="conn")

    # ---------- обновление программы ----------

    def app_update_check(self, auto: bool = False) -> dict:
        """Есть ли новая версия программы (подписанный файл выпуска). auto — само скачать и подготовить."""
        s = self.settings
        if not update.configured():
            raise RuntimeError("Автообновление появится, когда у программы будет свой репозиторий на GitHub.")
        self.progress("Проверяю обновление программы")
        manifest = self._fetch_any(update.fetch_manifest, "Обновление программы")
        s["app_update_checked"] = time.time()
        ver = str(manifest.get("version", ""))
        info = {"version": ver, "notes": str(manifest.get("notes", ""))[:2000], "staged": False,
                "critical": update.critical(manifest)}
        if not update.newer(ver, APP_VERSION):
            s["app_update_info"] = {}
            self.save()
            self.log(f"Обновлений программы нет: {APP_VERSION} — последняя версия.")
            self.notify("settings")
            return {"version": APP_VERSION, "newer": False}
        self.log(f"Вышла новая версия программы: {ver}.")
        if info["critical"]:
            self.log("Это важное обновление: в твоей версии нашли проблему, обнови программу как можно скорее.")
        if auto or s.get("app_update", True):
            self.check_stop()
            self.progress(f"Скачиваю обновление {ver}")
            self._fetch_any(lambda p: update.stage(manifest, self.paths.data_dir, p), "Обновление программы")
            info["staged"] = True
            self.log(f"Обновление {ver} скачано и проверено — установится при следующем запуске программы.")
            self.tray_queue.append(("Enigma", i18n.tr(f"Обновление {ver} установится при следующем запуске.")
                                    if s.get("lang") == "en" else f"Обновление {ver} установится при следующем запуске."))
        s["app_update_info"] = info
        self.save()
        self.notify("settings")
        return dict(info, newer=True)

    # ---------- 1.33: обновление из файла (из Telegram-канала) ----------

    def update_file_scan(self) -> dict | None:
        """Найти в «Загрузках» файл обновления новее этой версии и проверить его подпись."""
        found = None
        for f in update.find_files():
            try:
                info = update.inspect_file(f["path"])
            except update.UpdateError as exc:
                self.log(f"Файл обновления {os.path.basename(f['path'])}: {exc}")
                continue
            if update.key_configured() and not info["trusted"]:
                self.log(f"Файл обновления {os.path.basename(f['path'])} не подписан автором программы — пропускаю.")
                continue
            found = {"path": f["path"], "name": os.path.basename(f["path"]), "version": info["version"],
                     "notes": info["notes"], "trusted": info["trusted"]}
            break
        staged = (self.settings.get("app_update_info") or {}).get("staged")
        if found and staged and (self.settings.get("app_update_info") or {}).get("version") == found["version"]:
            found = None  # уже подготовлено — ждёт перезапуска
        changed = (found or {}).get("path") != (self.update_file or {}).get("path")
        self.update_file = found
        if changed:
            self.notify("settings")
        if found and self._update_file_told != found["version"] and self.settings.get("app_update", True):
            self._update_file_told = found["version"]
            self.tell(f"Найдено обновление {found['version']} в «Загрузках» — открой программу, чтобы установить.")
        return found

    def update_from_file(self, path: str = "") -> dict:
        """Поставить обновление из файла: найденного в «Загрузках», выбранного вручную или указанного."""
        if path == "pick":
            path = self._pick_update_file()
            if not path:
                return {"cancelled": True}
        elif not path:
            f = self.update_file or self.update_file_scan()
            if not f:
                raise RuntimeError("Файл обновления не найден. Скачай Enigma-…-update.zip из канала "
                                   "или нажми «Выбрать файл».")
            path = f["path"]
        if geofile.is_lists_file(path):  # в окне выбрали файл списков сайтов — ставим его
            return self.geo_from_file(path)
        self.progress("Проверяю файл обновления")
        try:
            info = update.stage_file(path, self.paths.data_dir)
        except update.UpdateError as exc:
            raise RuntimeError(f"Обновление не установлено: {exc}.") from exc
        s = self.settings
        s["app_update_info"] = {"version": info["version"], "notes": info["notes"], "staged": True,
                                "from_file": True, "signed": info["trusted"]}
        self.update_file = None
        self.save()
        if info["trusted"]:
            self.log(f"Обновление {info['version']} из файла проверено (подпись автора верна) — установится после перезапуска.")
        else:
            self.log(f"Обновление {info['version']} из файла проверено — установится после перезапуска.")
        self.notify("settings")
        return info

    def geo_file_scan(self) -> dict | None:
        """1.34: найти в «Загрузках» файл списков сайтов новее тех, что стоят, и проверить его."""
        found = None
        for f in geofile.find_files(self.paths):
            try:
                info = geofile.inspect(f["path"])
            except geofile.ListsError as exc:
                self.log(f"Файл списков {os.path.basename(f['path'])}: {exc}")
                continue
            if update.key_configured() and not info["trusted"]:
                self.log(f"Файл списков {os.path.basename(f['path'])} не подписан автором программы — пропускаю.")
                continue
            found = {"path": f["path"], "name": os.path.basename(f["path"]), "date": info["date"], "trusted": info["trusted"]}
            break
        changed = (found or {}).get("path") != (self.geo_file or {}).get("path")
        self.geo_file = found
        if changed:
            self.notify("settings")
        if found and self._geo_file_told != found["date"]:
            self._geo_file_told = found["date"]
            self.tell(f"Найдены списки сайтов от {found['date']} в «Загрузках» — открой «Обновления», чтобы поставить.")
        return found

    def geo_from_file(self, path: str = "") -> dict:
        """Поставить списки сайтов из файла: найденного в «Загрузках» или выбранного в окне Windows."""
        if path == "pick":
            path = self._pick_update_file()
            if not path:
                return {"cancelled": True}
        elif not path:
            f = self.geo_file or self.geo_file_scan()
            if not f:
                raise RuntimeError("Файл списков не найден. Скачай Enigma-lists-….zip из канала или нажми «Выбрать файл».")
            path = f["path"]
        self.progress("Ставлю списки сайтов из файла")
        try:
            try:
                info = geofile.install(path, self.paths)
            except PermissionError:
                with self._conn_lock:  # файлы держит ядро — как в update_geo: отключиться, заменить, подключиться
                    server = self.current if self.connected else None
                    self.disconnect(quiet=True)
                    info = geofile.install(path, self.paths)
                    if server:
                        self.connect(server)
        except geofile.ListsError as exc:
            raise RuntimeError(f"Списки не поставлены: {exc}.") from exc
        self.settings["last_geo_check"] = time.time()
        self.save()
        self.resolve("geo_old")
        self.geo_file = None
        if info["trusted"]:
            self.log(f"Списки заблокированных сайтов от {info['date']} поставлены из файла (подпись автора верна).")
        else:
            self.log(f"Списки заблокированных сайтов от {info['date']} поставлены из файла.")
        if self.core_running:
            self.reconnect()
        self.notify("status")
        self.notify("settings")
        return info

    def _pick_update_file(self) -> str:
        """Окно Windows «Открыть файл» (без лишних библиотек — через PowerShell)."""
        if os.name != "nt":
            raise RuntimeError("Выбор файла работает в Windows. Положи файл в «Загрузки» — программа найдёт его сама.")
        script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; "
                  "$d=New-Object System.Windows.Forms.OpenFileDialog; "
                  "$d.Filter='Enigma (update, lists)|Enigma-*.zip;VedomyjVPN-*-update*.zip|ZIP|*.zip'; "
                  "$d.InitialDirectory=Join-Path $env:USERPROFILE 'Downloads'; "
                  "if($d.ShowDialog() -eq 'OK'){$d.FileName}")
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-STA", "-NonInteractive", "-Command", script],
                                 capture_output=True, timeout=600, creationflags=0x08000000).stdout
        except (OSError, subprocess.SubprocessError):
            return ""
        return out.decode("utf-8", "replace").strip().splitlines()[-1].strip() if out.strip() else ""

    def _app_update_auto(self) -> None:
        try:
            self.app_update_check(auto=True)
        except Cancelled:
            raise
        except Exception as exc:
            self.log(f"Автообновление программы: {exc}")
            # 1.38.2: не повторять на каждом круге — следующая попытка через час (или через обычный срок, если он меньше)
            hours = float(self.settings.get("app_update_hours") or 24)
            self.settings["app_update_checked"] = time.time() - max(0.0, hours - 1) * 3600
            self.save()

    # ---------- проверка утечек ----------

    # ---------- 1.39: «Отладка» и безопасный режим ----------

    # Безопасный режим: самый простой путь, который должен работать всегда. Настройки человека не меняются —
    # поверх них кладутся эти значения (overlay), «Выйти» их убирает.
    RESCUE = {"tun_enabled": False, "zapret_enabled": False, "accel_core": False, "dpi_main": "", "failover": False,
              "multi_enabled": False, "auto_routes": False, "fp_auto": False, "mask_auto": False, "dns_encrypted": False,
              "kill_switch": False, "game_mode": False, "tg_route": False, "wl_priority": False, "system_proxy": True,
              "block_quic": False, "routes": {}, "app_routes": {}, "proxies": [], "mode": "vpn", "engine_pick": "auto"}

    def debug_run(self) -> dict:
        """«Найти, где обрыв»: цепочка звеньев от сети компьютера до сайтов через VPN (debugchain.py)."""
        self.progress("Ищу, где обрыв")
        res = debugchain.run(self, stop=self.check_stop)
        self.last_debug = res
        # в журнал — коротко и переводимо (подробности — в разделе «Отладка», на языке окна)
        self.log("Отладка: есть обрыв — подробности в разделе «Отладка»." if res["broken"] else
                 "Отладка: связь работает, есть предупреждения." if any(x["state"] == "warn" for x in res["items"]) else
                 "Отладка: всё в порядке на всех звеньях.")
        self.notify("debug")
        return res

    def full_check_run(self) -> None:
        """1.39.3: «Полная проверка» прямо в окне программы (без командной строки): тот же full_check.py, но без
        окна — его ход и итог видны в «Отладке». Перед ней — разрешение Windows (одно окно, дальше не спрашивает)."""
        script = os.path.join(self.paths.app_dir, "full_check.py")
        if not os.path.isfile(script):
            raise RuntimeError("Полной проверки нет в этой сборке.")
        try:
            got = self.admin_prepare()
            if got == "installed":
                self.log("Разрешение Windows получено и запомнено — дальше программа его не спрашивает.")
        except Exception as exc:  # noqa: BLE001 — без прав проверка всё равно пройдёт, только без части пунктов
            self.log(f"Разрешение Windows не получено ({exc}) — проверка пойдёт без него.")
        py = sys.executable or "python"
        folder, name = os.path.split(py)
        if name.lower() == "pythonw.exe" and os.path.isfile(os.path.join(folder, "python.exe")):
            py = os.path.join(folder, "python.exe")
        out_json = os.path.join(self.paths.data_dir, "full_check_result.json")
        try:
            os.remove(out_json)
        except OSError:
            pass
        fc = {"running": True, "lines": [], "at": time.time(), "items": [], "errors": 0, "warnings": 0, "summary": [],
              "path": ""}
        self.fullcheck = fc
        self.notify("fullcheck")
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        proc = subprocess.Popen([py, "-u", script, "--no-open", "--json-out", out_json], cwd=self.paths.app_dir,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env,
                                creationflags=flags)
        stop = self.task_stop()
        last = 0.0

        def watch():
            stop.wait()
            if proc.poll() is None:
                proc.terminate()
        threading.Thread(target=watch, name="fullcheck-stop", daemon=True).start()
        try:
            for raw in proc.stdout:
                line = raw.decode("utf-8", "replace").rstrip()
                if not line.strip():
                    continue
                fc["lines"] = (fc["lines"] + [line])[-300:]
                self.progress(line[:160])
                if time.monotonic() - last > 0.7:
                    last = time.monotonic()
                    self.notify("fullcheck")
            proc.wait()
        finally:
            fc["running"] = False
            if stop.is_set():
                fc["stopped"] = True
            try:
                with open(out_json, encoding="utf-8") as f:
                    fc.update(json.load(f))
                os.remove(out_json)
            except (OSError, ValueError):
                pass
            self.notify("fullcheck")
        if stop.is_set():
            raise Cancelled()
        self.log(f"Полная проверка: ошибок {fc.get('errors', 0)}, предупреждений {fc.get('warnings', 0)}. Итог — в «Отладке».")

    def _fullcheck_view(self) -> dict | None:
        fc = self.fullcheck
        if not fc:
            return None
        return {"running": fc.get("running"), "lines": list(fc.get("lines") or [])[-40:], "at": fc.get("at"),
                "items": fc.get("items") or [], "errors": fc.get("errors", 0), "warnings": fc.get("warnings", 0),
                "summary": fc.get("summary") or [], "has_report": bool(fc.get("path")), "stopped": bool(fc.get("stopped"))}

    def full_check_report(self) -> str:
        fc = self.fullcheck or {}
        try:
            with open(fc.get("path") or "", encoding="utf-8") as f:
                return f.read()
        except OSError:
            raise RuntimeError("Отчёта полной проверки ещё нет.") from None

    def full_check_folder(self) -> None:
        fc = self.fullcheck or {}
        path = fc.get("path") or ""
        if os.name == "nt" and os.path.isfile(path):
            subprocess.Popen(f'explorer /select,"{path}"')  # показать файл в Проводнике

    def full_check_open(self) -> str:
        """1.39.2: «Полная проверка» из окна — тот же «Полная проверка.bat» в своём окне (5–10 минут): код программы,
        установка, функции Windows, блокировки в этой сети, серверы под нагрузкой. Отчёт — в папке «Отчёты»."""
        bat = os.path.join(self.paths.app_dir, FULL_CHECK_BAT)
        if os.name != "nt" or not os.path.isfile(bat):
            raise RuntimeError("Полная проверка есть только в версии для Windows.")
        subprocess.Popen(["cmd", "/c", "start", "", bat], cwd=self.paths.app_dir, creationflags=0x08000000)
        self.log("Полная проверка запущена в отдельном окне. Отчёт будет в папке «Отчёты».")
        return "Полная проверка запущена в отдельном окне."

    def debug_report(self) -> str:
        res = getattr(self, "last_debug", None)
        if not res:
            raise RuntimeError("Сначала нажми «Найти, где обрыв».")
        return f"Enigma {APP_VERSION}\n" + debugchain.report(res)

    def rescue_on(self) -> None:
        if self.rescue:
            return
        self.rescue = True
        self.settings.overlay = dict(self.settings.overlay or {}, **self.RESCUE)
        self.log("Безопасный режим включён: только прокси, без TUN, ускорения и своих правил. Твои настройки не менялись.")
        self.notify("settings")
        if self.connected:
            self.reconnect(urgent=True)

    def rescue_off(self) -> None:
        if not self.rescue:
            return
        self.rescue = False
        ov = {k: v for k, v in (self.settings.overlay or {}).items() if k not in self.RESCUE}
        if self.safe_mode:  # безопасный запуск (protect.py) — его ключи остаются
            ov.update({k: False for k in protect.SAFE_OFF})
        self.settings.overlay = ov
        self.log("Безопасный режим выключен: снова твои настройки.")
        self.notify("settings")
        if self.connected:
            self.reconnect(urgent=True)

    def debug_action(self, action: str) -> str:
        """Кнопки «что сделать» из итога отладки. Только этот список."""
        if action == "flush_dns":
            return "Кеш DNS сброшен." if debugchain.flush_dns() else "Кеш DNS сбросить не получилось."
        if action == "proxy_fix":
            if not (self.connected and not self.tun_active and self.settings.get("system_proxy", True)):
                raise RuntimeError("Системный прокси программы сейчас не нужен.")
            sysproxy.enable(self.settings["http_port"])
            return "Системный прокси снова указывает на программу."
        if action == "reconnect":
            if not self.current:
                raise RuntimeError("Сначала выбери сервер.")
            self.connect(self.current)
            return "VPN перезапущен."
        if action == "rescue_on":
            self.rescue_on()
            return "Безопасный режим включён."
        if action == "rescue_off":
            self.rescue_off()
            return "Безопасный режим выключен."
        if action == "compat_on":
            self.settings["tun_compat"] = True
            self.save()
            self.log("Режим совместимости с другими VPN включён: их сети и DNS идут мимо туннеля.")
            if self.connected:
                self.reconnect(urgent=True)
            return "Режим совместимости включён."
        raise RuntimeError("неизвестное действие")

    def leak_test(self) -> dict:
        """Видят ли сайты настоящий IP, через кого идёт DNS, не уходят ли WebRTC/UDP и IPv6 мимо VPN.
        Адреса показываются только в окне программы — в журнал и отчёты они не пишутся."""
        if not self.connected:
            raise RuntimeError("Сначала подключись к VPN — проверять нечего.")
        items: list[dict] = []

        def add(state: str, title: str, detail: str = "", fix: str = "") -> None:
            items.append({"state": state, "title": i18n.tr(title), "detail": i18n.tr(detail), "fix": i18n.tr(fix)})
        tun_on = bool(self.tun_active)
        self.progress("Проверяю утечки: IP")
        try:
            vpn = leaks.ip_info(self.ports["health"])
        except Exception as exc:
            vpn = {"ip": "", "isp": "", "country": ""}
            add("error", "Через VPN не удалось узнать адрес", netutil.human_error(exc))
        self.check_stop()
        try:
            real = leaks.ip_info(self._direct_http())
        except Exception:
            real = {"ip": "", "isp": "", "country": ""}
        if vpn["ip"]:
            if real["ip"] and vpn["ip"] == real["ip"]:
                add("error", "VPN не меняет адрес: сайты видят твой настоящий IP",
                    f"{vpn['ip']} ({vpn['country']})", "Выбери другой сервер — этот работает неправильно.")
            else:
                add("ok", "Сайты через VPN видят адрес сервера, а не твой", f"{vpn['ip']} ({vpn['country']}, {vpn['isp']})")
        if self.settings.get("mode", "vpn") == "smart" and not self.net_profile.get("mode"):
            add("info", "Обычные сайты идут напрямую и видят настоящий адрес — так устроен экономный режим",
                "Через VPN идут заблокированные и закрытые для России сайты.",
                "Нужно, чтобы через VPN шло всё, — выбери режим «Всё через VPN».")
        elif self.settings.get("ru_direct", True) and not self.net_profile.get("mode"):
            add("info", "Российские сайты идут напрямую и видят настоящий адрес",
                "Так банки, Госуслуги и магазины открываются быстрее и не просят капчу.",
                "Нужно через VPN совсем всё — выключи «Российские сайты без VPN» в настройках.")
        self.check_stop()
        self.progress("Проверяю утечки: DNS")
        if tun_on:
            try:
                d = leaks.dns_info(None)
                if real["isp"] and leaks.same_isp(real["isp"], d["geo"]):
                    add("error", "Запросы DNS идут через провайдера", d["geo"],
                        "Включи «Шифрование DNS» и «Защиту от утечек».")
                else:
                    add("ok", "DNS не идёт через провайдера", d["geo"])
            except Exception as exc:
                add("info", "DNS проверить не удалось", netutil.human_error(exc))
        else:
            add("ok", "DNS: браузеры отдают адреса сайтов программе",
                "Провайдер не видит, какие сайты открываются через VPN.")
        self.check_stop()
        self.progress("Проверяю утечки: WebRTC")
        mapped = leaks.stun_mapped()
        if not tun_on:
            if mapped and real["ip"] and mapped == real["ip"]:
                add("warn", "WebRTC в браузере может показать сайтам настоящий адрес",
                    "В режиме системного прокси звонки в браузере и WebRTC идут мимо программы.",
                    "Включи режим TUN или поставь в браузер расширение, которое отключает WebRTC.")
            else:
                add("ok", "WebRTC не показывает настоящий адрес")
        elif mapped and real["ip"] and mapped == real["ip"]:
            add("error", "Звонки и WebRTC идут мимо VPN", "", "Включи «Защиту от утечек» в «Функциях».")
        else:
            add("ok", "Звонки и WebRTC идут через VPN" if mapped else "WebRTC не показывает настоящий адрес")
        self.check_stop()
        self.progress("Проверяю утечки: IPv6")
        v6 = leaks.ipv6_address()
        if v6 and tun_on and not self.settings.get("leak_protection"):
            add("error", "IPv6 идёт мимо VPN", "", "Включи «Защиту от утечек» в «Функциях».")
        elif v6 and not tun_on:
            add("info", "IPv6 есть, но через системный прокси он не утекает", "")
        else:
            add("ok", "IPv6 не утекает")
        bad = sum(1 for x in items if x["state"] == "error")
        warn = sum(1 for x in items if x["state"] == "warn")
        self.log(f"Проверка утечек: проблем {bad}, предупреждений {warn}.")
        result = {"items": items, "errors": bad, "warnings": warn, "at": time.time()}
        self.last_leaks = result
        self.notify("leaks", result=result)
        return result

    # ---------- профили сетей ----------

    _net_runner = None  # подмена в самопроверке

    def _net_watch(self) -> None:
        """Сменилась сеть: в чужой (открытый Wi-Fi или отмеченный чужим) — VPN сам, всё через VPN, kill switch."""
        s = self.settings
        net = netprofile.current(self._net_runner)
        sig = (net.get("kind"), net.get("ssid"), net.get("open"), bool(s.get("net_profiles", True)),
               tuple(s.get("net_trusted") or []), tuple(s.get("net_untrusted") or []))
        if sig == self._net_sig and not self.net_profile.get("captive"):
            return
        first = self._net_sig is None
        kind = netprofile.classify(net, s.get("net_trusted") or [], s.get("net_untrusted") or [])
        public = kind == "public" and s.get("net_profiles", True)
        name = net.get("ssid") or ("проводная сеть" if net.get("kind") == "wired" else "")
        if public and netutil.captive_portal():
            # сеть просит войти через свою страницу: VPN и kill switch её закрыли бы — ждём входа
            if not self.net_profile.get("captive") or sig != self._net_sig:
                self.log(f"Сеть «{name}» просит войти (страница входа). Открой браузер и войди — "
                         "после этого VPN включится сам.")
                self.tray_queue.append(("Enigma", i18n.tr(f"Сеть «{name}» просит войти: открой браузер.")
                                        if s.get("lang") == "en" else f"Сеть «{name}» просит войти: открой браузер."))
            self._net_sig = sig
            self.net_profile = dict(net, profile=kind, kill=False, mode="", captive=True)
            self.notify("status")
            return
        if sig == self._net_sig and self.net_profile.get("captive"):
            self.log(f"Вход в сеть «{name}» выполнен.")
        if not first and sig[:3] != (self._net_sig or (None, None, None))[:3]:
            self._net_cache = None  # другая сеть — у неё может быть другой провайдер
            self._way_saved = ""
            net_moved = True
            if self.dpi_mode == "zapret" and self.zapret.running_name:
                threading.Thread(target=self._zapret_iface_check, daemon=True).start()
        else:
            net_moved = False
        self._net_sig = sig
        if self.settings.get("cert_watch", True):  # новая сеть — проверим, не перехватывают ли в ней HTTPS
            threading.Thread(target=self._cert_watch, daemon=True).start()
        old_mode = self.net_profile.get("mode", "")
        self.net_profile = dict(net, profile=kind, kill=public, mode="vpn" if public else "")
        if public:
            if net.get("open"):
                self.log(f"Сеть «{name}» — чужая (открытая, без пароля): VPN включается сам, весь трафик — через VPN, "
                         "kill switch включён.")
            else:
                self.log(f"Сеть «{name}» — чужая: VPN включается сам, весь трафик — через VPN, kill switch включён.")
            self.tray_queue.append(("Enigma", i18n.tr(f"Чужая сеть «{name}»: весь трафик — через VPN.")
                                    if s.get("lang") == "en" else f"Чужая сеть «{name}»: весь трафик — через VPN."))
        elif not first and name:
            self.log(f"Сеть «{name}» — своя: обычные настройки.")
        self.notify("status")
        if self.conn_busy():
            return
        if public and not self.connected and not self.kill_on and self.servers:
            srv = self.best() or self.find(s.get("last_server_key", ""))
            if srv:
                self.run_task("Подключаюсь", self.connect, srv, lane="conn")
        elif self.connected and old_mode != self.net_profile["mode"]:
            # чужая сеть: весь трафик через VPN нужен сразу (защита), а не «когда затихнет»
            self.run_task("Применяю настройки сети", self.reconnect, True, lane="conn")
        elif net_moved:
            self._net_changed()

    # ---------- проверка сертификатов (подмена HTTPS) ----------

    def cert_check(self, quick: bool = False) -> dict:
        """Стоит ли в системе сертификат Минцифры и не подменяют ли сертификаты сайтов — напрямую и через VPN.
        quick — две контрольные площадки вместо четырёх (фоновая проверка)."""
        if not quick:
            self.progress("Проверяю сертификаты")
        vpn_port = self.ports.get("health") if self.connected else None
        res = certcheck.check(vpn_port, hosts=certcheck.PROBE_HOSTS[:2] if quick else None)
        res["time"] = time.time()
        res["acked"] = sorted(self.settings.get("cert_root_ack") or []) == sorted(res["russian_root"])
        self.cert_result = res
        if res["mitm"]:
            first = next(i for i in res["items"] if i["state"] in ("error", "warn"))
            self.problem("cert_mitm", "В этой сети подменяют сертификаты сайтов", first["title"], where="Защита",
                         fix="Включи «Всё через VPN» и kill switch. Пароли вводи только через VPN.", level="error")
        else:
            self.resolve("cert_mitm")
        if res["vpn_mitm"]:
            self.problem("cert_vpn", "Сервер VPN подменяет сертификаты сайтов", self.current.name if self.current else "",
                         where="Защита", fix="Смени сервер и не вводи пароли, пока не сменишь.", level="error")
        else:
            self.resolve("cert_vpn")
        if res["russian_root"] and not res["acked"]:
            self.problem("cert_root", "В системе стоит сертификат Минцифры", ", ".join(res["russian_root"]), where="Защита",
                         fix="Им можно подписать любой сайт. Подробнее и кнопка «Понятно» — «Настройки → Проверка сертификатов».")
        else:
            self.resolve("cert_root")
        if not quick or res["errors"] or res["warnings"]:
            self.log(f"Проверка сертификатов: ошибок {res['errors']}, предупреждений {res['warnings']}.")
        view = self.certs_view()
        self.notify("certs", result=view)
        return view

    def certs_view(self) -> dict | None:
        """Итог проверки сертификатов для окна — на языке, который выбран сейчас (хранится по-русски)."""
        res = getattr(self, "cert_result", None)
        if not res:
            return None
        return dict(res, items=[dict(i, title=i18n.tr(i["title"]), detail=i18n.tr(i["detail"]), fix=i18n.tr(i["fix"]))
                                for i in res["items"]])

    def cert_ack(self) -> None:
        """«Понятно, это я поставил» — сертификат Минцифры больше не показывается как проблема (пока не сменится)."""
        roots = list((getattr(self, "cert_result", None) or {}).get("russian_root") or certcheck.russian_roots())
        self.settings["cert_root_ack"] = sorted(roots)
        self.save()
        self.resolve("cert_root")
        if getattr(self, "cert_result", None):
            self.cert_result["acked"] = True
        self.notify("settings")

    def _cert_watch(self) -> None:
        if getattr(self, "_cert_watching", False):
            return
        self._cert_watching = True
        try:
            time.sleep(8)  # дать сети подняться
            self.cert_check(quick=True)
        except Exception as exc:
            if errorlog.is_bug(exc):
                self.errors.record_exc(exc, "проверка сертификатов")
        finally:
            self._cert_watching = False

    CLOCK_MAX_SKEW = 120  # с: VMess отказывает при расхождении больше ~2 минут, сертификаты — при сильном

    def _clock_check(self) -> None:
        """Неточные часы — частая причина «ничего не работает»: VMess и проверка сертификатов зависят от времени."""
        skew = netutil.clock_skew()
        if skew is None:
            return
        if abs(skew) > self.CLOCK_MAX_SKEW:
            mins = max(1, round(abs(skew) / 60))
            title = (f"Часы на компьютере спешат на {mins} мин" if skew > 0
                     else f"Часы на компьютере отстают на {mins} мин")
            self.problem("clock", title, "Серверы VMess и защищённые соединения не работают, если часы сбиты.",
                         where="Часы Windows",
                         fix="Параметры → Время и язык → Дата и время: включи «Установить время автоматически» "
                             "и нажми «Синхронизировать».", level="warn")
        else:
            self.resolve("clock")

    def net_mark(self, kind: str) -> str:
        """Отметить текущую сеть Wi-Fi своей или чужой."""
        ssid = self.net_profile.get("ssid", "")
        if not ssid:
            raise RuntimeError("Сейчас нет подключения к Wi-Fi — отмечать нечего.")
        s = self.settings
        trusted = [x for x in s.get("net_trusted") or [] if x != ssid]
        untrusted = [x for x in s.get("net_untrusted") or [] if x != ssid]
        (trusted if kind == "home" else untrusted).append(ssid)
        s["net_trusted"], s["net_untrusted"] = trusted[-50:], untrusted[-50:]
        self.save()
        self.log(f"Сеть «{ssid}» отмечена как своя." if kind == "home" else f"Сеть «{ssid}» отмечена как чужая.")
        self._net_watch()
        self.notify("settings")
        return ssid

    def _sub_alerts(self) -> None:
        """Подписка скоро закончится или кончается трафик — предупредить заранее (раз в день, значком и у трея)."""
        s = self.settings
        on = s.get("sub_alerts", True)
        now = time.time()
        sent = s.setdefault("sub_alerts_sent", {})
        for meta in s.get("subscriptions") or []:
            sid = meta["id"]
            u = meta.get("usage") or {}
            name = self.sub_name(meta)
            alerts: list[tuple[str, str, str, str]] = []  # (ключ, уровень, заголовок, пояснение)
            exp = u.get("expire")
            if exp:
                days = (float(exp) - now) / 86400
                if days <= 0:
                    alerts.append(("expire", "error", f"Подписка «{name}» закончилась",
                                   "Продли её у провайдера — без неё серверы перестанут работать."))
                elif days <= 3:
                    alerts.append(("expire", "warn", f"Подписка «{name}» закончится через {max(1, round(days))} дн.",
                                   "Продли её у провайдера заранее, чтобы VPN не пропал."))
            total = u.get("total") or 0
            used = (u.get("upload") or 0) + (u.get("download") or 0)
            if total > 0 and used >= total:
                alerts.append(("traffic", "error", f"В подписке «{name}» закончился трафик",
                               "Докупи трафик у провайдера или дождись нового периода."))
            elif total > 0 and used >= total * 0.9:
                alerts.append(("traffic", "warn", f"В подписке «{name}» осталось меньше 10% трафика",
                               f"Израсходовано {subscription.human_bytes(used)} из {subscription.human_bytes(total)}."))
            keys = {k for k, *_ in alerts}
            for kind in ("expire", "traffic"):
                if kind not in keys or not on:
                    self.resolve(f"sub_{kind}:{sid}")
            if not on:
                continue
            for kind, level, title, fix in alerts:
                self.problem(f"sub_{kind}:{sid}", title, "", where="Главная → подписки", fix=fix, level=level)
                mark = f"{sid}:{kind}:{level}"
                if now - float(sent.get(mark, 0)) > 86400:
                    sent[mark] = now
                    en = s.get("lang") == "en"
                    self.tray_queue.append(("Enigma", i18n.tr(title) if en else title))
                    self.save()

    def _due(self, hours_key: str, last: float) -> bool:
        hours = float(self.settings.get(hours_key) or 0)
        return hours > 0 and time.time() - float(last or 0) >= hours * 3600

    def _auto_update_check(self) -> None:
        """Аккуратное автообновление: по одному делу за раз, только когда программа ничем не занята,
        и без разрыва текущего подключения."""
        if self.is_busy():
            return
        s = self.settings
        if s["subscriptions"] and self._due("auto_update_hours", s.get("last_sub_update")):
            self.run_task("Автообновление серверов", self.update_subscription)
            return
        geo_last = s.get("last_geo_check") or 0
        age = self.paths.geo_age_days()
        if age is not None:
            geo_last = max(float(geo_last), time.time() - age * 86400)
        if self._due("geo_update_hours", geo_last):
            self.run_task("Автообновление списков сайтов", self.update_geo, False)
            return
        if s.get("app_update", True) and update.configured() and self._due("app_update_hours", s.get("app_update_checked")):
            self.run_task("Автообновление программы", self._app_update_auto)
            return
        if self.paths.xray_exists() and self._due("core_update_hours", s.get("last_core_check")):
            self.run_task("Автообновление ядра", self._auto_update_core)
            return
        if (self.dpi_paths.zapret_installed() or self.dpi_paths.byedpi_installed()) \
                and self._due("dpi_update_hours", s.get("last_dpi_check")):
            self.run_task("Автообновление zapret и ByeDPI", self.update_dpi, True)

    def _install_pending_core(self) -> None:
        """Ставит заранее скачанное новое ядро, пока оно не запущено."""
        try:
            if xray.install_pending_xray(self.paths):
                self.xray_ver = xray.xray_version(self.paths)
                self.log(f"Установлено новое ядро Xray: версия {self.xray_ver or '?'}.")
        except Exception as exc:
            self.log(f"Новое ядро пока не установлено: {exc}")

    def _auto_update_core(self) -> None:
        """Проверяет номер новой версии (маленький запрос). Архив качается, только если версия новее;
        при работающем VPN новое ядро ставится при следующем подключении или запуске."""
        self.settings["last_core_check"] = time.time()
        self.save()
        proxy = self.ports.get("health") if self.connected else None
        self._update_tun_engines(proxy)
        latest = xray.latest_xray_version(proxy)
        if not latest or not self.xray_ver or latest == self.xray_ver:
            return
        self.progress(f"Скачиваю ядро Xray {latest}")
        if self.connected:
            self._fetch_any(lambda p: xray.download_xray(self.paths, proxy_port=p, install=False), "Ядро Xray")
            self.log(f"Скачано ядро Xray {latest} — установится при следующем подключении.")
        else:
            self._fetch_any(lambda p: xray.download_xray(self.paths, proxy_port=p, install=False), "Ядро Xray")
            xray.install_pending_xray(self.paths)
            self.xray_ver = xray.xray_version(self.paths)
            self.log(f"Ядро Xray обновлено: версия {self.xray_ver or '?'}.")
        self._check_files()
        self.notify("status")

    def _tail_access_log(self) -> None:
        # из монитора и из действий окна одновременно: без замка одни и те же строки посчитались бы дважды
        with self._tail_lock:
            self._tail_access_log_locked()

    def _tail_access_log_locked(self) -> None:
        try:
            size = os.path.getsize(self.paths.access_log)
        except OSError:
            return
        if size < self._log_pos:
            self._log_pos = 0
        if size > 30 * 1024 * 1024:
            # журнал соединений не должен расти бесконечно
            try:
                open(self.paths.access_log, "w").close()
                self._log_pos = 0
            except OSError:
                pass
            return
        if size == self._log_pos:
            return
        with open(self.paths.access_log, "rb") as f:
            f.seek(self._log_pos)
            data = f.read(min(size - self._log_pos, 2 * 1024 * 1024))
            self._log_pos += len(data)
        changed = False
        for raw in data.decode("utf-8", "replace").splitlines():
            item = xray.parse_access_line(raw)
            if not item:
                continue
            host = item["host"]
            entry = self.connections.get(host)
            if entry is None:
                entry = self.connections[host] = {"host": host, "count": 0, "route": "", "last": "",
                                                  "port": item["port"]}
                self._auto_offer(host, item["outbound"], item["port"])  # новый адрес — автоподбор проверит его
            entry["count"] += 1
            entry["route"] = item["outbound"]
            self._host_log.append((time.time(), host, item["outbound"]))
            entry["last"] = item["time"]
            changed = True
        if len(self.connections) > 2000:
            for host, _ in sorted(self.connections.items(), key=lambda kv: kv[1]["last"])[:500]:
                self.connections.pop(host, None)
        if changed:
            self.notify("connections")

    # ---------- Happ ----------

    def happ_link(self) -> str:
        return happ.profile_link(self.settings)

    # ---------- режим ----------

    def set_mode(self, mode: str) -> None:
        if mode not in routing.MODES:
            raise RuntimeError("Неизвестный режим.")
        self.settings["mode"] = mode
        self.save()
        self.log(f"Режим: {routing.MODES[mode]}.")
        if self.connected:
            self.reconnect()
        else:
            self.notify("status")

    # ---------- состояние для интерфейса ----------

    PROTO_LABELS = {"shadowsocks": "SS", "socks": "SOCKS5", "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan",
                    "hy2": "Hysteria2", "hysteria2": "Hysteria2", "mtproto": "MTProto", "happ": "Happ",
                    "tuic": "TUIC", "anytls": "AnyTLS", "amneziawg": "AmneziaWG", "wireguard": "WARP"}

    def _busy_kind(self) -> str:
        """Что именно сейчас выполняется — чтобы интерфейс показал «Остановить» на нужной кнопке.
        1.35: сначала по названию задачи (оно не меняется), потом по текущему шагу. Раньше — только по шагу:
        «Автонастройка» на шаге «Проверяю серверы» превращалась в «test», и «Остановить» пропадала с её кнопки."""
        return self._kind_of(self.busy_title) if self._kind_of(self.busy_title) != "other" else self._kind_of(self.busy_text)

    @staticmethod
    def _kind_of(t: str) -> str:
        t = t or ""
        for word, kind in (("Полная проверка", "fullcheck"), ("Проверяю всё", "health"), ("Проверка программы", "check"), ("Проверяю сайт", "site"), ("Чиню сайт", "repair"), ("Проверяю утечки", "leaks"), ("Ищу, где обрыв", "debug"), ("Проверяю сертификаты", "certs"), ("Проверяю обновление программы", "app_update"),
                           ("Скачиваю обновление", "app_update"), ("Автообновление программы", "app_update"), ("Подбираю путь для", "app_pick"), ("Проверяю прокси", "proxy"), ("Подбираю стратегию", "dpi_pick"), ("Проверяю YouTube", "dpi_check"),
                           ("Проверяю свою стратегию", "dpi_pick"), ("Включаю TUN", "connect"), ("Мультисервер", "services"), ("Включаю раздачу", "hotspot"), ("Открываю окно для входа", "vps"), ("Вхожу на сервер по ключу", "vps"), ("Свой сервер", "vps"), ("Скачиваю новую версию Xray", "vps"), ("Проверяю настройки сервера", "vps"), ("Перезапускаю Xray", "vps"),
                           ("Ставлю списки сайтов", "geo_file"), ("Ставлю обновление", "app_update"), ("Ставлю", "vps"), ("Создаю ключи", "vps"), ("Записываю настройки сервера", "vps"),
                           ("Включаю ускорение", "vps"), ("Запускаю Xray на сервере", "vps"),
                           ("Выключаю раздачу", "hotspot"),
                           ("Включаю", "dpi"), ("Проверяю серверы", "test"), ("Замеряю скорость", "speed"), ("Проверяю сервисы", "services"),
                           ("Автонастройка", "auto"), ("Автопилот", "auto"), ("Обновляю", "update"),
                           ("Скачиваю", "update"), ("Загружаю подписку", "update"), ("Добавляю подписку", "update"),
                           ("Подключ", "connect"), ("Отключ", "connect"), ("Переподключ", "connect"),
                           ("Применяю", "connect"), ("Меняю", "connect")):
            if t.startswith(word):
                return kind
        return "other"

    @staticmethod
    def status_code(s: Server, r: dict) -> str:
        """Состояние сервера кодом — интерфейс сам подпишет его на нужном языке."""
        if s.stub:
            return "stub"
        if not s.supported:
            return "unsupported"
        if s.engine == "awg":
            return "awg"  # проверяется только включением
        if r.get("testing"):
            return "speed" if "скорост" in r.get("status", "") else "testing"
        if not r:
            return "untested"
        if r.get("ok"):
            return "unstable" if r.get("speed_ok") is False else "ok"
        status = r.get("status", "")
        if "настро" in status:
            return "config_error"
        if "ядр" in status:
            return "core_error"
        if "перестал" in status:
            return "lost"
        return "fail"

    def server_info(self, s: Server, best_key: str = "", game_key: str = "") -> dict:
        cc, clean = countries.detect(s.name)
        r = s.result or {}
        return {
            "code": self.status_code(s, r), "testing": bool(r.get("testing")),
            "key": s.key, "sub": s.sub_id, "name": clean, "cc": cc,
            "protocol": "DNS" if links.is_xdns(s) else dialect.LABEL if dialect.is_vproto(s)
            else self.PROTO_LABELS.get(s.protocol, s.protocol.upper()),
            "supported": s.supported, "note": i18n.tr(s.note), "has_link": bool(s.link), "endpoint": s.endpoint,
            "mask": bool(r.get("mask")), "wl": self.is_wl_server(s), "fp": r.get("fp") or "", "cut": bool(r.get("cut")),
            "ok": r.get("ok"), "delay": r.get("delay_ms"), "ping": r.get("ping_ms"), "jitter": r.get("jitter_ms"),
            "speed": r.get("speed_mbps"), "status": i18n.tr(r.get("status", "")), "error": i18n.tr(r.get("error", "")),
            "tested": bool(r), "best": s.key == best_key, "game": s.key == game_key,
            "up": r.get("up_mbps"), "up_best": bool(s.key and s.key == self.settings.get("up_best")),
            "insecure": s.insecure, "stub": s.stub, "kind": links.kind_of(s), "vkind": dialect.kind(s),
            "current": bool(self.connected and self.current and self.current.key == s.key)
            or bool(self.awg_active and self.awg_active.key == s.key),
        }

    def journal_state(self) -> dict:
        """Журнал подключения для окна: последние записи и сколько раз программа переподключала сама."""
        items = [dict(it, kind_text=i18n.tr(journal.KINDS.get(it["kind"], it["kind"])),
                      who=it.get("who") if it.get("who") == "user" else i18n.tr(it.get("who") or "программа"),
                      why=i18n.tr(it.get("why") or "")) for it in self.journal.recent(30)]
        auto = ("switch", "hotswap", "reconnect", "fail")
        return {"items": items, "auto_hour": self.journal.count(auto, 3600), "auto_day": self.journal.count(auto, 86400)}

    def state(self) -> dict:
        s = self.settings
        best = self.best()
        game = self.best(for_games=True)
        best_key = best.key if best else ""
        game_key = game.key if game and game.key != best_key else ""
        servers = list(self.servers)
        subs = []
        for meta in s["subscriptions"]:
            own = [x for x in servers if x.sub_id == meta["id"]]
            usage = meta.get("usage") or {}
            subs.append({
                "id": meta["id"], "name": self.sub_name(meta), "title": meta.get("title", ""),
                "host": urlsplit(meta["url"]).hostname or "", "usage": usage,
                "usage_text": subscription.usage_text(usage), "last_update": meta.get("last_update", 0),
                "error": i18n.tr(self.sub_errors.get(meta["id"], "")), "count": sum(1 for x in own if not x.stub),
                "notices": [x.name for x in own if x.stub],
                "working": sum(1 for x in own if (x.result or {}).get("ok")),
            })
        manual = [x for x in servers if x.sub_id == "manual"]
        if manual:
            subs.append({"id": "manual", "name": i18n.tr("Мои серверы"), "title": "", "host": "", "usage": {},
                         "usage_text": "", "last_update": 0, "error": "", "count": len(manual), "notices": [],
                         "working": sum(1 for x in manual if (x.result or {}).get("ok"))})
        svc = []
        routes = self.routes_state()
        for item in services.SERVICES:
            route = routing.route_for_host(item["domains"][0], s.get("mode", "smart"), s.get("proxy_list", ""),
                                           s.get("direct_list", ""), s.get("block_list", ""), s.get("ru_direct", True))
            if self.geo_in_use and route == "direct" and not item.get("russian"):
                route = "lists"
            rule = routing.user_rule(item["domains"][0], s)
            own = routes["services"].get(item["name"]) or {}
            svc.append({"name": item["name"], "russian": bool(item.get("russian")), "route": route,
                        "rule": rule, "choice": rule or own.get("value") or "auto", "warn": "" if rule else own.get("warn", ""),
                        "results": self.service_results.get(item["name"], {})})
        return {
            "fullcheck": self._fullcheck_view(),
            "vps_ask": dict(self._vps_ask) if self._vps_ask else None,  # 1.39.3: ждём пароль от сервера
            "version": APP_VERSION,
            "connected": self.connected,
            "kill_on": self.kill_on,
            "accel_core": self.accel_core,
            "vpn_until": self.vpn_until,
            "traffic_totals": self.traffic_totals(),
            "app_update": {"configured": update.configured(), "auto": bool(s.get("app_update", True)),
                           "checked": s.get("app_update_checked", 0), "info": s.get("app_update_info") or {},
                           "version": APP_VERSION, "just_updated": self.just_updated,
                           "file": self.update_file, "signed_builds": update.key_configured(),
                           "geo_file": self.geo_file},
            "window_ctl": self.window_sizer is not None,
            "pin": {"set": bool(s.get("pin_hash")), "minutes": int(s.get("pin_lock_minutes") or 0)},
            "secure": {"on": bool(s.get("encrypt_data", True)), "available": secure.available()},
            "leaks": self.last_leaks, "debug": self.last_debug, "rescue": self.rescue,
            "certs": self.certs_view(),
            "errors_count": len(self.errors.entries),
            "net": {"kind": self.net_profile.get("kind", ""), "ssid": self.net_profile.get("ssid", ""),
                    "open": bool(self.net_profile.get("open")), "profile": self.net_profile.get("profile", ""),
                    "enabled": bool(s.get("net_profiles", True)), "kill": bool(self.net_profile.get("kill")),
                    "trusted": list(s.get("net_trusted") or []), "untrusted": list(s.get("net_untrusted") or [])},
            "current": self.server_info(self.current, best_key, game_key) if self.current and self.connected else None,
            "busy": i18n.tr(self.busy_text) if self.bg_busy() else "",
            "busy_kind": self._busy_kind() if self.bg_busy() else "",
            "conn_busy": i18n.tr(self.conn_text) if self.conn_busy() else "",
            "auto": self.auto_state(),
            "vpn_suspects": [dict(x, detail=i18n.tr(x["detail"])) for x in self.vpn_suspects],
            "apps": self.apps_state(),
            "hotkey": dict(self.hotkey_state, value=s.get("hotkey", "Ctrl+Alt+V"),
                           enabled=bool(s.get("hotkey_enabled", True))),
            "problems": self.problems_list(),
            "live": dict(self.live),
            "mode": s.get("mode", "smart"), "modes": {k: i18n.tr(v) for k, v in routing.MODES.items()},
            "ru_direct": bool(s.get("ru_direct", True)), "icon": s.get("icon", "monogram"),
            "theme": s.get("theme", "dark"), "sort": s.get("sort", "ping"), "collapsed": s.get("collapsed", []),
            "lang": s.get("lang", "ru"),
            "subs": subs,
            "servers": [self.server_info(x, best_key, game_key) for x in servers],
            "best": best_key,
            "settings": {k: s.get(k) for k in ("user_agent", "ping_host", "ping_path", "socks_port", "http_port",
                                               "system_proxy", "autopilot", "allow_lan", "auto_connect_on_start",
                                               "auto_update_hours", "proxy_list", "direct_list", "block_list",
                                               "game_mode", "autostart", "geo_update_hours", "core_update_hours",
                                               "dpi_update_hours", "leak_protection", "dns_encrypted",
                                               "lan_socks_port", "lan_http_port", "lan_auth", "lan_user", "lan_pass",
                                               "mask_auto", "multi_enabled", "whitelist_auto", "background", "block_quic",
                                               "tg_route", "auto_scope", *self.AUTO_FLAGS)},
            "lan_ip": netutil.lan_ip() if s.get("allow_lan") else "",
            "backup": self._backup_info(),
            "updates": {"xray": self.xray_ver, "xray_exists": self.paths.xray_exists(),
                        "geo_age": self.paths.geo_age_days(), "geo_ready": self.paths.geo_ready(),
                        "last_sub_update": s.get("last_sub_update", 0)},
            "geo_in_use": self.geo_in_use,
            "services": svc,
            "routes": {"sites": routes["sites"], "sites_total": routes["sites_total"], "proxies": routes["proxies"]},
            "dpi": self.dpi_state(),
            "tun": self.tun_state(),
            "pro": self.pro_state(),
            "collect": self.collect_state(),
            "multi": self.multi_state(),
            "tg": self.tg_state(),
            "whitelist_mode": self.whitelist_mode,
            "wl": self.wl_state(),
            "nw": self.nw_state(),
            "warp": self.warp_state(),
            "hotspot": self.hotspot_state(),
            "awg": self.awg_state(),
            "engine": self.engine_state(),
            "method": self.method(),
            "journal": self.journal_state(),
            "family": self.family_state(),
            "dispatcher": self.dispatcher_state(),
            "ladder": {"step": i18n.tr(self.ladder_step) if self.ladder_step else "",
                       "retry_at": self._ladder_next if self._ladder_next > time.time() else 0,
                       "what_works": self.what_works, "way": i18n.tr(ladder.way_text(self.current))
                       if self.current and self.connected else "", **self.net_memory_state(),
                       "data": dict(self.data_last, error=i18n.tr(self.data_last.get("error") or ""))
                       if self.data_last and self.connected and self.current
                       and self.data_last.get("server") == self.current.key else None,
                       "last": dict(self.ladder_last, text=i18n.tr(self.ladder_last["text"])) if self.ladder_last else None,
                       "net_known": bool(self._way_saved)},
        }

    def connections_list(self, limit: int = 500) -> list[dict]:
        items = sorted(list(self.connections.values()), key=lambda x: x["last"], reverse=True)[:limit]
        sites = [k[5:] for k in (self.settings.get("routes") or {}) if k.startswith("site:")]
        return [dict(it, rule=routing.user_rule(it["host"], self.settings)
                     or ("custom" if any(routing.user_rule(it["host"], {"proxy_list": x}) for x in sites) else ""))
                for it in items]
