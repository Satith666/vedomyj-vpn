package com.pultvpn.app.core;

import java.util.Map;
import java.util.TreeMap;

/**
 * Коды проблем (1.38.2) — как pult/codes.py на ПК (сверка: coretest Dump codes). Человек пишет «у меня E-101»,
 * ответ — раздел FAQ.md. Коды не меняются между версиями; новый ключ — новый код.
 */
public final class Codes {
    private Codes() {
    }

    public static final Map<String, String> C = new TreeMap<String, String>();

    static {
        C.put("accel_core", "E-402");
        C.put("av_deleted", "E-602");
        C.put("awg_dead", "E-404");
        C.put("awg_down", "E-405");
        C.put("awg_engine", "E-403");
        C.put("cert_mitm", "E-702");
        C.put("cert_root", "E-704");
        C.put("cert_vpn", "E-703");
        C.put("clock", "E-306");
        C.put("connect", "E-101");
        C.put("core_crash", "E-104");
        C.put("dpi", "E-401");
        C.put("foreign_dpi", "E-304");
        C.put("geo_old", "E-603");
        C.put("kill_switch", "E-106");
        C.put("no_working", "E-102");
        C.put("other_vpn", "E-302");
        C.put("port_busy", "E-107");
        C.put("proto_blocked", "E-501");
        C.put("proxy_hijack", "E-305");
        C.put("safe_mode", "E-604");
        C.put("sched_renew", "E-502");
        C.put("secure", "E-701");
        C.put("server_down", "E-103");
        C.put("services", "E-301");
        C.put("stub", "E-202");
        C.put("sub", "E-201");
        C.put("subupd", "E-203");
        C.put("task", "E-605");
        C.put("tun", "E-105");
        C.put("warp_dead", "E-406");
        C.put("warp_fallback", "E-108");
        C.put("whitelist", "E-303");
        C.put("xray_missing", "E-601");
    }

    /** «subalert_…» и «sub_x:…» → «sub», «sub_<id>» (не обновляется) → «subupd», «servers» → «no_working». */
    public static String keyOf(String problemKey) {
        String k = problemKey == null ? "" : problemKey;
        int colon = k.indexOf(':');
        String base = colon < 0 ? k : k.substring(0, colon);
        if (base.startsWith("subalert_") || (base.startsWith("sub_") && colon >= 0)) {
            return "sub";
        }
        if (base.startsWith("sub_")) {
            return "subupd";
        }
        return base.equals("servers") ? "no_working" : base;
    }

    public static String codeFor(String problemKey) {
        String c = C.get(keyOf(problemKey));
        return c == null ? "" : c;
    }
}
