package com.pultvpn.app.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Свой протокол VEDOMYJ — как pult/dialect.py: шифрование VLESS Encryption ядра Xray (вид «полностью случайный»,
 * свой паддинг), вид трафика — свой «диалект» у каждого сервера. 1.28 (VEDOMYJ 2) — три варианта: TCP (HTTP-приветствие
 * и дальше sudoku «текст»), HTTP (XHTTP, много коротких запросов) и UDP (mKCP под видом RTP, прыжки по портам).
 * Порядок обращений к генератору случайных чисел тот же, что на ПК, — сверка Dump vproto.
 */
public final class Dialect {
    private Dialect() {
    }

    public static final int[] PROTO_MIN = {26, 10, 21};
    public static final String LABEL = "VEDOMYJ";
    public static final String NAME = "Свой протокол";
    public static final int[] PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095};
    public static final int[] UPORTS = {3478, 3479, 3480, 3481, 5349, 19302, 19303, 19304};
    public static final int HOP_FIRST = 20000, HOP_BLOCKS = 12, HOP_SIZE = 1000;
    public static final String[] KINDS = {"tcp", "http", "udp", "https", "quic"};
    /** 1.36: порты HTTPS — вариант HTTPS берёт первый свободный (как HPORTS на ПК). */
    public static final int[] HPORTS = {8443, 2053, 2083, 2087, 2096, 9443};

    /** mKCP варианта UDP у клиента и у сервера — как KCP и KCP_SERVER на ПК. */
    public static Map<String, Object> kcp() {
        return Json.obj("mtu", 1300L, "tti", 20L, "uplinkCapacity", 20L, "downlinkCapacity", 100L);
    }

    public static Map<String, Object> kcpServer() {
        return Json.obj("mtu", 1300L, "tti", 20L, "uplinkCapacity", 100L, "downlinkCapacity", 20L);
    }

    /** Приставка к имени сервера в списке: «», « HTTP», « UDP», « HTTPS», « QUIC». */
    public static String kindName(String kind) {
        return "http".equals(kind) ? " HTTP" : "udp".equals(kind) ? " UDP" : "https".equals(kind) ? " HTTPS"
                : "quic".equals(kind) ? " QUIC" : "";
    }

    static final String[] SYL = {"ba", "ve", "do", "mi", "ra", "lo", "ki", "su", "ne", "to", "za", "pe", "ri", "mo", "la",
            "ny", "te", "vi", "go", "sa", "ku", "re", "na", "bo"};
    static final String[] SUB = {"cdn", "static", "img", "media", "api", "files", "assets", "content"};
    static final String[] TLD = {"ru", "net", "com", "io", "su", "org"};
    static final String[] WORDS = {"api", "static", "feed", "media", "assets", "sync", "update", "content", "files", "img",
            "data", "v1", "v2", "v3", "stream", "news", "lib", "events", "chunk", "pkg"};
    static final String[] PARAMS = {"lang", "v", "id", "t", "ref", "page", "s", "rev"};
    static final String[] UA = {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
            "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36"};
    static final String[] SERVERS = {"nginx", "nginx/1.24.0", "nginx/1.26.3", "openresty", "Apache"};
    static final String[] CTYPES = {"application/octet-stream", "text/plain; charset=utf-8", "application/json",
            "text/html; charset=utf-8"};
    static final String HEX = "0123456789abcdef";

    static final String[][] RX = {
            {"path", "/[a-z0-9/]{1,60}"},
            {"query", "[a-z]{1,8}=[0-9a-f]{1,16}"},
            {"host", "[a-z0-9]{1,12}\\.[a-z]{2,12}\\.[a-z]{2,4}"},
            {"ua", "[A-Za-z0-9 ()/.,;:_-]{10,160}"},
            {"server", "[A-Za-z0-9/._-]{2,24}"},
            {"ctype", "[a-z/+.-]{3,40}(; charset=utf-8)?"},
    };
    static final String[][] RX2 = { // 1.28: поля вариантов HTTP и UDP (у диалектов 1.26 их нет — только вариант TCP)
            {"encPad", "100-\\d{1,4}-\\d{1,5}(\\.\\d{1,3}-\\d{1,4}-\\d{1,5}){1,4}"},
            {"xpad", "\\d{1,4}-\\d{1,4}"},
            {"ssrcC", "[0-9a-f]{8}"},
            {"ssrcS", "[0-9a-f]{8}"},
    };

    /** Случайный диалект сервера (rnd == null — надёжный генератор). */
    public static Map<String, Object> make(Warp.Rnd rnd) {
        final Warp.Rnd r = rnd != null ? rnd : Warp.SECURE;
        StringBuilder word = new StringBuilder();
        int n = 3 + r.next(2); // 3–4 слога: не похоже на настоящие короткие домены
        for (int i = 0; i < n; i++) {
            word.append(SYL[r.next(SYL.length)]);
        }
        StringBuilder path = new StringBuilder();
        n = 1 + r.next(3);
        for (int i = 0; i < n; i++) {
            path.append("/").append(WORDS[r.next(WORDS.length)]);
        }
        StringBuilder query = new StringBuilder(PARAMS[r.next(PARAMS.length)]).append('=');
        n = 4 + r.next(9);
        for (int i = 0; i < n; i++) {
            query.append(HEX.charAt(r.next(HEX.length())));
        }
        int padMin = 1 + r.next(8);
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("path", path.toString());
        d.put("query", query.toString());
        String sub = SUB[r.next(SUB.length)];
        d.put("host", sub + "." + word + "." + TLD[r.next(TLD.length)]);
        d.put("ua", UA[r.next(UA.length)]);
        d.put("server", SERVERS[r.next(SERVERS.length)]);
        d.put("ctype", CTYPES[r.next(CTYPES.length)]);
        d.put("padMin", (long) padMin);
        d.put("padMax", (long) (padMin + 4 + r.next(15)));
        // 1.28 (порядок обращений к генератору — только дописываем в конец: сверка с ПК)
        int a1 = 64 + r.next(137), a2 = 600 + r.next(801), b1 = 50 + r.next(41), b2 = 20 + r.next(101);
        int c1 = 30 + r.next(41), c2 = 800 + r.next(2201);
        d.put("encPad", "100-" + a1 + "-" + a2 + "." + b1 + "-0-" + b2 + "." + c1 + "-0-" + c2);
        int x1 = 50 + r.next(151), x2 = 600 + r.next(801);
        d.put("xpad", x1 + "-" + x2);
        d.put("rtpPt", (long) (96 + r.next(32)));
        StringBuilder sc = new StringBuilder(), ss = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            sc.append(HEX.charAt(r.next(HEX.length())));
        }
        for (int i = 0; i < 8; i++) {
            ss.append(HEX.charAt(r.next(HEX.length())));
        }
        d.put("ssrcC", sc.toString());
        d.put("ssrcS", ss.toString());
        d.put("hop", (long) (HOP_FIRST + r.next(HOP_BLOCKS) * HOP_SIZE));
        return d;
    }

    /** Диалект попадает в скрипт сервера и настройки ядра: только известные поля и безопасные знаки. */
    public static Map<String, Object> check(Map<String, Object> d) {
        return check(d, false);
    }

    /** full — нужны и поля 1.28 (варианты HTTP и UDP); без него они проверяются, только если есть. */
    public static Map<String, Object> check(Map<String, Object> d, boolean full) {
        if (d == null) {
            throw new IllegalArgumentException("dialect");
        }
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        for (String[] kv : RX) {
            Object v = d.get(kv[0]);
            if (!(v instanceof String) || !((String) v).matches(kv[1])) {
                throw new IllegalArgumentException("dialect: " + kv[0]);
            }
            out.put(kv[0], v);
        }
        Object lo = d.get("padMin"), hi = d.get("padMax");
        if (!isInt(lo) || !isInt(hi)) {
            throw new IllegalArgumentException("dialect: padding");
        }
        long a = ((Number) lo).longValue(), b = ((Number) hi).longValue();
        if (a < 0 || a > b || b > 40) {
            throw new IllegalArgumentException("dialect: padding");
        }
        out.put("padMin", a);
        out.put("padMax", b);
        boolean any = d.containsKey("rtpPt") || d.containsKey("hop");
        for (String[] kv : RX2) {
            any |= d.containsKey(kv[0]);
        }
        if (!full && !any) {
            return out;
        }
        for (String[] kv : RX2) {
            Object v = d.get(kv[0]);
            if (!(v instanceof String) || !((String) v).matches(kv[1])) {
                throw new IllegalArgumentException("dialect: " + kv[0]);
            }
            out.put(kv[0], v);
        }
        Object pt = d.get("rtpPt"), hop = d.get("hop");
        if (!isInt(pt) || ((Number) pt).longValue() < 96 || ((Number) pt).longValue() > 127) {
            throw new IllegalArgumentException("dialect: rtpPt");
        }
        if (!isInt(hop)) {
            throw new IllegalArgumentException("dialect: hop");
        }
        long h = ((Number) hop).longValue();
        if (h < HOP_FIRST || h >= HOP_FIRST + (long) HOP_BLOCKS * HOP_SIZE || (h - HOP_FIRST) % HOP_SIZE != 0) {
            throw new IllegalArgumentException("dialect: hop");
        }
        out.put("rtpPt", ((Number) pt).longValue());
        out.put("hop", h);
        return out;
    }

    private static boolean isInt(Object v) {
        return v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte;
    }

    /** Порты прыжков UDP: «20000-20999». */
    public static String hopRange(Map<String, Object> d) {
        long h = ((Number) d.get("hop")).longValue();
        return h + "-" + (h + HOP_SIZE - 1);
    }

    public static String request(Map<String, Object> d) {
        return "GET " + d.get("path") + "?" + d.get("query") + " HTTP/1.1\r\nHost: " + d.get("host") + "\r\nUser-Agent: "
                + d.get("ua") + "\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n";
    }

    public static String response(Map<String, Object> d) {
        return "HTTP/1.1 200 OK\r\nServer: " + d.get("server") + "\r\nContent-Type: " + d.get("ctype")
                + "\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n";
    }

    /** Finalmask протокола: внутри — sudoku «текст» с паддингом, снаружи — HTTP-приветствие. */
    public static Map<String, Object> mask(Map<String, Object> dial, String password) {
        Map<String, Object> d = check(dial);
        return Json.obj("tcp", Json.arr(
                Json.obj("type", "sudoku", "settings", Json.obj("password", password, "ascii", "prefer_ascii",
                        "paddingMin", d.get("padMin"), "paddingMax", d.get("padMax"))),
                Json.obj("type", "header-custom", "settings", Json.obj(
                        "clients", Json.arr(Json.arr(Json.obj("delay", 0L, "type", "str", "packet", request(d)))),
                        "servers", Json.arr(Json.arr(Json.obj("delay", 0L, "type", "str", "packet", response(d))))))));
    }

    /** 12 байт заголовка RTP: версия 2, свой тип полезной нагрузки, случайные номер и время, постоянный SSRC. */
    static List<Object> rtpHeader(long pt, String ssrc) {
        String hex = Long.toHexString(pt);
        return Json.arr(Json.obj("type", "hex", "packet", "80" + (hex.length() < 2 ? "0" + hex : hex)),
                Json.obj("rand", 6L), Json.obj("type", "hex", "packet", ssrc));
    }

    /** Finalmask варианта UDP, как udp_mask на ПК: шифрование пакетов mKCP, у клиента «шум», снаружи RTP,
     * hopIp — адрес сервера (только IP): каждое соединение — на свой порт из блока прыжков. */
    public static Map<String, Object> udpMask(Map<String, Object> dial, String password, boolean client, String hopIp) {
        Map<String, Object> d = check(dial, true);
        List<Object> layers = Json.arr(Json.obj("type", "mkcp-legacy", "settings", Json.obj("header", "", "value", password)));
        if (client) {
            layers.add(Json.obj("type", "noise", "settings", Json.obj("reset", "30-60",
                    "noise", Json.arr(Json.obj("rand", "40-180", "delay", "5-20")))));
        }
        long pt = (Long) d.get("rtpPt");
        layers.add(Json.obj("type", "header-custom", "settings", Json.obj(
                "client", rtpHeader(pt, (String) d.get("ssrcC")), "server", rtpHeader(pt, (String) d.get("ssrcS")))));
        String ip = hopIp == null ? "" : hopIp.replace("[", "").replace("]", "");
        if (client && !ip.isEmpty() && Text.isIp(ip)) {
            layers.add(Json.obj("type", "udphop", "settings", Json.obj("mode", "perconnremote", "remoteIPs", Json.arr(ip),
                    "remotePorts", hopRange(d))));
        }
        return Json.obj("udp", layers);
    }

    /** Вариант HTTP на сервере: путь и сайт диалекта, паддинг запросов — только свой. */
    public static Map<String, Object> xhttpServer(Map<String, Object> dial) {
        Map<String, Object> d = check(dial, true);
        return Json.obj("path", d.get("path"), "host", d.get("host"), "mode", "auto", "xPaddingBytes", d.get("xpad"));
    }

    /** 1.36, как quic_mask на ПК: Salamander (пакеты QUIC перемешаны паролем), снаружи — заголовок RTP. */
    public static Map<String, Object> quicMask(Map<String, Object> dial, String password) {
        Map<String, Object> d = check(dial, true);
        long pt = (Long) d.get("rtpPt");
        return Json.obj("udp", Json.arr(Json.obj("type", "salamander", "settings", Json.obj("password", password)),
                Json.obj("type", "header-custom", "settings", Json.obj(
                        "client", rtpHeader(pt, (String) d.get("ssrcC")), "server", rtpHeader(pt, (String) d.get("ssrcS"))))));
    }

    /** Вариант HTTP у клиента: свой паддинг запросов (тот же, что ждёт сервер). */
    public static Map<String, Object> xhttpExtra(Map<String, Object> dial) {
        return Json.obj("xPaddingBytes", check(dial, true).get("xpad"));
    }

    private static List<String> types(Map<String, Object> fm, String key) {
        List<String> out = new ArrayList<String>();
        List<Object> l = Json.list(fm, key);
        for (Object x : l == null ? new ArrayList<Object>() : l) {
            Map<String, Object> m = Json.map(x);
            if (m != null && m.get("type") instanceof String) {
                out.add((String) m.get("type"));
            }
        }
        return out;
    }

    /** Маскировка своего протокола: TCP (sudoku + HTTP-приветствие) или UDP (mKCP + RTP, не DNS-туннель). */
    public static boolean isVprotoSs(Map<String, Object> ss) {
        Map<String, Object> fm = Json.map(ss, "finalmask");
        List<String> tcp = types(fm, "tcp"), udp = types(fm, "udp");
        return tcp.contains("sudoku") && tcp.contains("header-custom")
                || udp.contains("mkcp-legacy") && udp.contains("header-custom") && !udp.contains("xdns")
                || udp.contains("salamander") && udp.contains("header-custom");
    }

    private static boolean vlessEnc(Map<String, Object> ob) {
        try {
            Map<String, Object> user = Json.map(Json.list(Json.map(Json.list(Json.map(ob, "settings"), "vnext").get(0)), "users").get(0));
            Object e = user.get("encryption");
            return e instanceof String && ((String) e).startsWith("mlkem768x25519plus.");
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Вариант своего протокола ("tcp", "http", "udp", "https", "quic") или "" — это не свой протокол. */
    public static String kind(Server s) {
        if (s == null || s.outbound == null) {
            return "";
        }
        Map<String, Object> ss = Json.map(s.outbound, "streamSettings");
        if (ss == null) {
            return "";
        }
        if (isVprotoSs(ss)) {
            return "kcp".equals(ss.get("network")) ? "udp" : "hysteria".equals(ss.get("network")) ? "quic" : "tcp";
        }
        Map<String, Object> xs = Json.map(ss, "xhttpSettings");
        Object sec = ss.get("security");
        Map<String, Object> tls = Json.map(ss, "tlsSettings");
        if ("xhttp".equals(ss.get("network")) && "tls".equals(sec) && xs != null && "stream-one".equals(xs.get("mode"))
                && Json.map(xs, "extra") != null && Json.map(xs, "extra").containsKey("xPaddingBytes")
                && tls != null && tls.get("pinnedPeerCertSha256") != null && !"".equals(tls.get("pinnedPeerCertSha256"))) {
            return "https";
        }
        if ("xhttp".equals(ss.get("network")) && (sec == null || "none".equals(sec)) && vlessEnc(s.outbound) && xs != null
                && "packet-up".equals(xs.get("mode")) && Json.map(xs, "extra") != null
                && Json.map(xs, "extra").containsKey("xPaddingBytes")) {
            return "http";
        }
        return "";
    }

    /** Сервер говорит на своём протоколе (любой из трёх вариантов). */
    public static boolean isVproto(Server s) {
        return !kind(s).isEmpty();
    }
}
