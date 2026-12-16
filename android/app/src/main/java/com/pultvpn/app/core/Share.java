package com.pultvpn.app.core;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Перенос настроек: тот же формат, что у программы для Windows ("pult-vpn-settings").
 * Чужой файл или QR-код — недоверенные данные: каждое значение проверяется, неизвестное пропускается.
 * Ссылки на подписки и свои серверы попадают в файл только по отдельной галочке.
 */
public final class Share {
    private Share() {
    }

    public static final String FORMAT = "pult-vpn-settings";
    static final int MAX_SUBS = 20;
    static final int MAX_SERVERS = 100;

    /** Настройки, которые понимает телефон. */
    static final List<String> BOOLS = Arrays.asList("ru_direct", "autopilot", "dns_encrypted",
            "mask_auto", "whitelist_auto", "dpi_youtube", "dpi_discord", "dpi_steam", "sub_alerts",
            "block_quic", "dpi_fallback");
    static final List<String> TEXTS = Arrays.asList("proxy_list", "direct_list", "block_list",
            "dpi_custom");
    /** Настройки программы для Windows, которые на телефоне не нужны: пропускаются без предупреждения. */
    static final Set<String> WINDOWS_ONLY = new HashSet<String>(Arrays.asList("system_proxy", "game_mode",
            "auto_connect_on_start", "auto_update_hours", "geo_update_hours", "core_update_hours", "dpi_update_hours",
            "dpi_main", "zapret_enabled", "zapret_strategy", "byedpi_role", "byedpi_strategy", "byedpi_custom", "tun_enabled", "tun_engine", "leak_protection", "multi_enabled",
            "background", "lan_auth", "ping_host", "ping_path", "auto_routes", "auto_stall", "torrent_route", "failover", "hotkey_enabled"));

    public static Map<String, Object> export(Map<String, Object> settings, boolean withSubs, boolean withServers,
                                             String appVersion) {
        Map<String, Object> s = new LinkedHashMap<String, Object>();
        s.put("mode", Json.str(settings, "mode", "vpn"));
        for (String k : BOOLS) {
            if (settings.containsKey(k)) {
                s.put(k, settings.get(k));
            }
        }
        for (String k : TEXTS) {
            String v = Json.str(settings, k);
            if (!v.isEmpty()) {
                s.put(k, v);
            }
        }
        if (!Json.str(settings, "user_agent").isEmpty()) {
            s.put("user_agent", Json.str(settings, "user_agent"));
        }
        Map<String, Object> data = Json.obj("format", FORMAT, "version", 1, "app", appVersion,
                "created", new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date()), "settings", s);
        if (withSubs) {
            List<Object> subs = new ArrayList<Object>();
            List<Object> list = Json.list(settings, "subscriptions");
            if (list != null) {
                for (Object o : list) {
                    Map<String, Object> m = Json.map(o);
                    subs.add(Json.obj("name", Json.str(m, "name"), "url", Json.str(m, "url")));
                }
            }
            data.put("subscriptions", subs);
        }
        if (withServers) {
            List<Object> links = Json.list(settings, "manual_links");
            data.put("servers", links == null ? new ArrayList<Object>() : links);
        }
        return data;
    }

    /** Проверяет чужие настройки. Возвращает {settings, subscriptions, servers, skipped}. Ничего не меняет. */
    public static Map<String, Object> parse(Object raw) {
        Map<String, Object> data = Json.map(raw);
        if (data == null || !FORMAT.equals(Json.str(data, "format"))) {
            throw new IllegalArgumentException(Text.t("Это не файл настроек Enigma.", "This is not an Enigma settings file."));
        }
        Map<String, Object> in = Json.map(data, "settings");
        Map<String, Object> settings = new LinkedHashMap<String, Object>();
        List<Object> skipped = new ArrayList<Object>();
        if (in != null) {
            for (Map.Entry<String, Object> e : in.entrySet()) {
                String k = e.getKey();
                Object v = e.getValue();
                if (WINDOWS_ONLY.contains(k) || k.equals("block_ads") || k.startsWith("ads_")) {
                    continue; // реклама из файлов прошлых версий — с 1.31 её нет
                }
                if (k.equals("mode")) {
                    if ("smart".equals(v) || "vpn".equals(v)) {
                        settings.put(k, v);
                    } else {
                        skipped.add(k);
                    }
                } else if (BOOLS.contains(k)) {
                    if (v instanceof Boolean) {
                        settings.put(k, v);
                    } else {
                        skipped.add(k);
                    }
                } else if (TEXTS.contains(k)) {
                    if (v instanceof String && ((String) v).length() <= 200000 && ((String) v).indexOf('\0') < 0) {
                        settings.put(k, v);
                    } else {
                        skipped.add(k);
                    }
                } else if (k.equals("user_agent")) {
                    if (v instanceof String && ((String) v).length() <= 200 && ((String) v).indexOf('\0') < 0) {
                        settings.put(k, v);
                    } else {
                        skipped.add(k);
                    }
                } else {
                    skipped.add(Text.shorten(k, 40));
                }
            }
        }
        List<Object> subs = new ArrayList<Object>();
        List<Object> rawSubs = Json.list(data, "subscriptions");
        if (rawSubs != null) {
            for (int i = 0; i < Math.min(MAX_SUBS, rawSubs.size()); i++) {
                Map<String, Object> m = Json.map(rawSubs.get(i));
                String url = Json.str(m, "url").trim();
                String low = url.toLowerCase();
                if (url.length() <= 4000 && (low.startsWith("http://") || low.startsWith("https://") || low.startsWith("happ://"))
                        && !low.startsWith("happ://crypt")) {
                    subs.add(Json.obj("url", url, "name", Text.shorten(Json.str(m, "name").trim(), 80)));
                } else {
                    skipped.add("subscription");
                }
            }
        }
        List<Object> servers = new ArrayList<Object>();
        List<Object> rawServers = Json.list(data, "servers");
        if (rawServers != null) {
            for (int i = 0; i < Math.min(MAX_SERVERS, rawServers.size()); i++) {
                Object o = rawServers.get(i);
                if (o instanceof String && ((String) o).contains("://") && ((String) o).length() <= 8000
                        && !((String) o).trim().contains("\n")) {
                    servers.add(((String) o).trim());
                } else {
                    skipped.add("server");
                }
            }
        }
        List<Object> sched = new ArrayList<Object>();
        List<Object> rawSched = Json.list(data, "sched");
        if (rawSched != null) {
            for (int i = 0; i < Math.min(MAX_SCHED, rawSched.size()); i++) {
                Map<String, Object> e = schedEntry(rawSched.get(i));
                if (e != null) {
                    sched.add(e);
                } else {
                    skipped.add("sched");
                }
            }
        }
        return Json.obj("settings", settings, "subscriptions", subs, "servers", servers, "sched", sched, "skipped", skipped);
    }

    static final int MAX_SCHED = 8;
    static final String[][] RX_SCHED = {{"key", "[0-9a-f]{64}"}, {"uid", "[0-9a-fA-F-]{36}"}, {"pw", "[A-Za-z0-9_-]{16,64}"},
            {"enc", "mlkem768x25519plus\\.native\\.[a-z0-9]+\\.[A-Za-z0-9_-]{20,300}"}, {"host", "[A-Za-z0-9.:\\[\\]-]{1,253}"}};

    static boolean isInt(Object o) {
        return o instanceof Long || o instanceof Integer;
    }

    /** 1.38: расписание из файла (как share._sched_entry): только известные поля строго своего вида. */
    static Map<String, Object> schedEntry(Object raw) {
        Map<String, Object> m = Json.map(raw);
        if (m == null) {
            return null;
        }
        for (String[] kr : RX_SCHED) {
            Object v = m.get(kr[0]);
            if (!(v instanceof String) || !((String) v).matches(kr[1])) {
                return null;
            }
        }
        List<Object> ports = Json.list(m, "ports");
        if (ports == null || ports.size() != 3) {
            return null;
        }
        List<Object> flat = new ArrayList<Object>();
        for (Object r : ports) {
            if (!(r instanceof List) || ((List<?>) r).size() != 3) {
                return null;
            }
            flat.addAll((List<?>) r);
        }
        flat.add(m.get("kp"));
        flat.add(m.get("until"));
        for (int i = 0; i < flat.size(); i++) {
            Object p = flat.get(i);
            if (!isInt(p)) {
                return null;
            }
            long v = ((Number) p).longValue();
            if (i < 10 ? !(v > 0 && v < 65536) : !(v > 0 && v < 1000000L)) {
                return null;
            }
        }
        if (!(m.get("knock") instanceof Boolean)) {
            return null;
        }
        Object nm = m.get("name");
        String name = nm instanceof String ? Text.shorten(((String) nm).trim(), 80) : "";
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("name", name);
        out.put("host", m.get("host"));
        for (String k : new String[]{"key", "uid", "pw", "enc", "ports", "kp", "until", "knock"}) {
            out.put(k, m.get(k));
        }
        return out;
    }

    /** Что за текст пришёл из QR-кода или буфера обмена. */
    public static String kind(String text) {
        String t = text == null ? "" : text.trim();
        String low = t.toLowerCase();
        if (t.startsWith("{") && t.contains(FORMAT)) {
            return "settings";
        }
        if (low.startsWith("wifi:")) {
            return "wifi";
        }
        if (Subscription.looksLikeServerLink(t) || t.contains("\nvless://") || t.contains("\nvmess://")
                || t.contains("\ntrojan://") || t.contains("\nss://") || (t.contains("[Interface]") && t.contains("[Peer]"))) {
            return "servers";
        }
        if (low.startsWith("enigma://") || low.startsWith("http://") || low.startsWith("https://") || low.startsWith("happ://add")
                || low.contains("://install-sub") || low.contains("://install-config") || low.startsWith("v2rayng://")) {
            return "subscription";
        }
        return "unknown";
    }
}
