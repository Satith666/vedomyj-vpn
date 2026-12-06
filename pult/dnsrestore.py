"""Возврат DNS компьютера после старой «блокировки рекламы через DNS» (до 1.31).

Та функция ставила DNS сетевых адаптеров на 127.0.0.1 (свой фильтр) и записывала прежние настройки
в data/dns_mode.json. Блокировки рекламы больше нет, но если программа прошлой версии закрылась, не вернув DNS
(или его вернуть не дали права), — при запуске прежние настройки возвращаются по этой записи и запись удаляется.
DNS меняет помощник с правами администратора — только командой netsh и только на прежние адреса (admin_helper.py).
"""

from __future__ import annotations

import json
import os

STATE_FILE = "dns_mode.json"


class DnsRestoreMixin:
    @property
    def _dns_state_path(self) -> str:
        return os.path.join(self.paths.data_dir, STATE_FILE)

    def _dns_restore(self) -> bool:
        """Вернуть DNS адаптеров как было (по записи) и удалить запись. False — не вышло, попробуем в следующий раз."""
        path = self._dns_state_path
        if not os.path.isfile(path):
            return True
        try:
            with open(path, encoding="utf-8") as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = {}
        ok = True
        for a in saved.get("adapters") or []:
            try:
                idx = str(int(a.get("index") or 0))
            except (TypeError, ValueError):
                continue
            servers = [x for x in a.get("servers") or [] if x != "127.0.0.1"][:2]
            args = ["static", idx] + servers if a.get("static") and servers else ["dhcp", idx]
            try:
                r = self.admin.run("dns", args)
            except Exception as exc:  # помощник не запустился (отказ в правах) — попробуем при следующем запуске
                r = {"ok": False, "error": str(exc)}
            ok = ok and bool(r.get("ok"))
        if ok:
            try:
                os.remove(path)
            except OSError:
                pass
        else:
            self.log("Не получилось вернуть прежний DNS компьютера — попробую при следующем запуске.")
        return ok

    def dns_startup(self) -> None:
        """При запуске: осталась запись прошлой версии — вернуть DNS компьютера как было."""
        if os.path.isfile(self._dns_state_path):
            self.log("Возвращаю DNS компьютера, который меняла блокировка рекламы прошлой версии.")
            self._dns_restore()
