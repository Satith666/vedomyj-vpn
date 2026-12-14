package com.pultvpn.app.core;

import java.util.Map;

/**
 * Действия интерфейса, которые выполняет только движок (без экрана Android): свои маршруты и прокси,
 * блокировка рекламы, обход замедлений. Общие для приложения и для проверки интерфейса в браузере.
 */
public final class Api {
    private Api() {
    }

    /** Нет такого действия. */
    public static final Object UNKNOWN = new Object();

    public static Object call(Engine e, String action, Map<String, Object> a) {
        switch (action) {
            case "routes":
                return e.routesState();
            case "route_service":
                e.setServiceRoute(Json.str(a, "name"), Json.str(a, "target", "auto"));
                return true;
            case "route_site":
                return e.routeSite(Json.str(a, "host"), Json.str(a, "target", "auto"), Json.bool(a, "main", false));
            case "warp_route": // «Через VPN и WARP», своего WARP ещё нет: создать (в фоне) и поставить маршрут
                return Json.str(a, "name").isEmpty() ? e.warpRouteTask("site", Json.str(a, "host"))
                        : e.warpRouteTask("svc", Json.str(a, "name"));
            case "family_dht":
                e.familySetDht(Json.bool(a, "on", true));
                return true;
            case "family_check":
                e.familyDhtNow();
                return true;
            case "warp_share":
                return e.warpShareText();
            case "add_proxy": {
                Map<String, Object> px = e.addProxy(Json.str(a, "raw"), Json.str(a, "name"), Json.str(a, "kind", "auto"),
                        Json.bool(a, "chain", true));
                e.checkProxy(Json.str(px, "id")); // сразу проверить: работает ли и какая страна
                return px;
            }
            case "update_proxy":
                e.updateProxy(Json.str(a, "id"), a.get("name") instanceof String ? (String) a.get("name") : null,
                        a.get("chain") instanceof Boolean ? (Boolean) a.get("chain") : null);
                return true;
            case "remove_proxy":
                e.removeProxy(Json.str(a, "id"));
                return true;
            case "check_proxy":
                return e.checkProxy(Json.str(a, "id"));
            case "dpi_set": {
                Map<String, Object> v = Json.map(a, "values");
                e.setDpi(v == null ? Json.obj() : v);
                return true;
            }
            case "method":
                e.setMethod(Json.str(a, "method"));
                return e.method();
            case "dpi_pick":
                return e.dpiPick();
            case "repair_site":
                return e.repairSite(Json.str(a, "host"));
            case "app_update_check":
                return e.appUpdateCheck();
            case "debug_run":
                return e.debugRun();
            case "debug_full":
                return e.debugFull();
            case "debug_report":
                return Json.obj("text", e.debugReport());
            case "debug_action": {
                String w = Json.str(a, "what");
                if ("rescue_on".equals(w) || "rescue_off".equals(w)) {
                    e.rescueSet("rescue_on".equals(w));
                } else if ("reconnect".equals(w)) {
                    e.restartIfOn();
                } else {
                    throw new Engine.UserError(Text.t("неизвестное действие", "unknown action"));
                }
                return true;
            }
            case "leak_test":
                return e.leakTest();
            case "speed_test":
                return e.speedTest();
            case "upload_pick":
                return e.uploadPick();
            case "cert_check":
                return e.certCheck();
            case "ladder_retry":
                return e.ladderRetry();
            case "data_check":
                return e.dataCheckTask();
            case "health_check":
                return e.healthCheck();
            case "net_memory_clear":
                e.netMemoryClear();
                return true;
            case "cert_ack":
                e.certAck();
                return true;
            case "errors_list":
                return e.errorsState();
            case "errors_issue":
                return e.errorsIssue();
            case "errors_clear":
                e.errorsClear();
                return true;
            case "errors_repo":
                return e.setErrorsRepo(Json.str(a, "repo"));
            case "engine_pick":
                e.setEnginePick(Json.str(a, "pick"));
                return true;
            case "awg_info":
                return e.awgInfo(Json.str(a, "key"));
            case "awg_connect":
                if (!e.awgConnect(Json.str(a, "key"))) {
                    throw new Engine.UserError(Text.t("Подожди: сейчас выполняется другая задача.", "Wait: another task is running."));
                }
                return true;
            case "awg_disconnect":
                e.awgDisconnect();
                return true;
            case "warp_create":
                if (!e.warpCreateTask()) {
                    throw new Engine.UserError(Text.t("Подожди: сейчас выполняется другая задача.", "Wait: another task is running."));
                }
                return true;
            case "warp_next":
                return e.warpNext(Json.str(a, "key"));
            case "family_me":
                e.familySetMe(Json.str(a, "name"));
                return true;
            case "family_invite":
                return e.familyInvite(Json.str(a, "device"));
            case "family_receive":
                return e.familyReceive(Json.str(a, "text"));
            case "family_accept":
                return e.familyAccept(Json.str(a, "text"), Json.str(a, "mode", "ask"));
            case "family_apply":
                if (!e.familyApplyTask(Json.str(a, "pair"))) {
                    throw new Engine.UserError(Text.t("Подожди: сейчас выполняется другая задача.", "Wait: another task is running."));
                }
                return true;
            case "family_decline":
                return Json.obj("text", e.familyDecline(Json.str(a, "pair")));
            case "family_send":
                return Json.obj("text", e.familySend(Json.str(a, "pair"), a.get("ops")));
            case "family_report":
                return Json.obj("text", e.familyReportText(Json.str(a, "pair")));
            case "family_mode":
                e.familySetMode(Json.str(a, "pair"), Json.str(a, "mode", "ask"));
                return true;
            // сбор ошибок, профессиональные настройки, предохранители
            case "wl_set":
                return e.wlSet(Json.bool(a, "on", false));
            case "nw_targets":
                return e.nwTargets();
            case "nw_fix":
                return e.nwFix(Json.str(a, "kind"), Json.str(a, "value"), Json.str(a, "target"));
            case "nw_undo":
                return e.nwUndo();
            case "collect_start":
                return e.collectStart(Json.num(a, "hours", 24));
            case "collect_stop":
                return e.collectStop();
            case "collect_text":
                try {
                    return e.collectText();
                } catch (java.io.IOException ex) {
                    throw new Engine.UserError(ex.getMessage());
                }
            case "pro_set": {
                Map<String, Object> vals = Json.map(a, "values");
                Map<String, Object> ok = new java.util.LinkedHashMap<String, Object>();
                if (vals != null) {
                    for (String k : Engine.PRO_KEYS) {
                        if (vals.get(k) instanceof Boolean) {
                            ok.put(k, vals.get(k));
                        }
                    }
                }
                e.setSettings(ok);
                if (Boolean.TRUE.equals(ok.get("tg_route"))) {
                    e.tgCheckLater(true); // 1.36.3: включили Telegram-путь — сразу найти сервер для Telegram
                }
                return e.proState();
            }
            case "pro_reset":
                return e.proReset();
            case "fuses_clear":
                e.fusesClear();
                return true;
            case "family_remove":
                e.familyRemove(Json.str(a, "pair"));
                return true;
            default:
                return UNKNOWN;
        }
    }
}
