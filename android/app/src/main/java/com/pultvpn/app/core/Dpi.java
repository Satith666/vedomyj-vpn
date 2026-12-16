package com.pultvpn.app.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Обход замедлений YouTube и Discord без VPN и без root. zapret на Android требует root, поэтому его нет.
 * 1.29: настоящий ByeDPI внутри приложения (собран из исходников, запускается локально как SOCKS5 на 127.0.0.1) —
 * те же приёмы, что на ПК: перестановка, поддельные пакеты, разделение, внеполосные данные. Если в этой сборке
 * ByeDPI нет — как раньше, ядро Xray «дробит» начало защищённого соединения.
 * Разные провайдеры ловят по-разному, поэтому способов несколько — программа сама подбирает рабочий.
 */
public final class Dpi {
    private Dpi() {
    }

    public static final class Strategy {
        public final String id;
        public final String ru;
        public final String en;
        final String packets;
        final String length;
        final String interval;
        /** Параметры ByeDPI ("" — способ ядра Xray). */
        public final String byedpi;

        Strategy(String id, String ru, String en, String packets, String length, String interval) {
            this(id, ru, en, packets, length, interval, "");
        }

        Strategy(String id, String ru, String en, String packets, String length, String interval, String byedpi) {
            this.id = id;
            this.ru = ru;
            this.en = en;
            this.packets = packets;
            this.length = length;
            this.interval = interval;
            this.byedpi = byedpi;
        }

        static Strategy bye(String id, String ru, String en, String args) {
            return new Strategy(id, ru, en, "", "", "", args);
        }

        public boolean isByeDpi() {
            return !byedpi.isEmpty();
        }

        public String title() {
            return Text.t(ru, en);
        }
    }

    public static final List<Strategy> STRATEGIES = Collections.unmodifiableList(Arrays.asList(
            new Strategy("tls_100", "Дробление приветствия TLS", "TLS hello fragments", "tlshello", "100-200", "10-20"),
            new Strategy("tls_10", "Мелкое дробление TLS", "Small TLS fragments", "tlshello", "10-30", "5-10"),
            new Strategy("tls_1", "Очень мелкое дробление TLS", "Tiny TLS fragments", "tlshello", "1-5", "1-3"),
            new Strategy("tls_slow", "Дробление TLS с паузами", "TLS fragments with pauses", "tlshello", "50-100", "30-50"),
            new Strategy("first_1", "Дробление первого пакета", "First packet fragments", "1-1", "1-3", "1-2"),
            new Strategy("first_3", "Дробление первых пакетов", "First packets fragments", "1-3", "5-10", "5-10"),
            // ByeDPI — те же наборы, что на ПК (pult/dpi.py BYEDPI_STRATEGIES)
            Strategy.bye("bd_disorder", "ByeDPI: перестановка частей", "ByeDPI: disorder", "--disorder 1"),
            Strategy.bye("bd_split_tls", "ByeDPI: разделение и запись TLS", "ByeDPI: split and TLS record", "--split 1+s --tlsrec 1+s"),
            Strategy.bye("bd_disorder_tls", "ByeDPI: перестановка и запись TLS", "ByeDPI: disorder and TLS record", "--disorder 1 --tlsrec 1+s"),
            Strategy.bye("bd_fake", "ByeDPI: поддельный пакет", "ByeDPI: fake packet", "--fake -1 --ttl 8"),
            Strategy.bye("bd_fake_tls", "ByeDPI: поддельный пакет и запись TLS", "ByeDPI: fake packet and TLS record", "--fake -1 --ttl 8 --tlsrec 1+s"),
            Strategy.bye("bd_split_disorder", "ByeDPI: разделение и перестановка", "ByeDPI: split and disorder", "--split 1+s --disorder 3+s"),
            Strategy.bye("bd_disorder_fake", "ByeDPI: перестановка с поддельным пакетом", "ByeDPI: disorder with fake", "--disorder 1 --fake -1"),
            Strategy.bye("bd_oob", "ByeDPI: внеполосные данные", "ByeDPI: out-of-band data", "--oob 1"),
            Strategy.bye("bd_oob_tls", "ByeDPI: внеполосные данные и запись TLS", "ByeDPI: OOB and TLS record", "--oob 1 --tlsrec 1+s"),
            Strategy.bye("bd_auto", "ByeDPI: авто при сбросе соединения", "ByeDPI: auto on reset", "--disorder 1 --auto=torst --tlsrec 1+s"),
            Strategy.bye("bd_fake_ttl5", "ByeDPI: поддельный пакет, короткий TTL", "ByeDPI: fake packet, short TTL", "--fake -1 --ttl 5"),
            Strategy.bye("bd_split_sni", "ByeDPI: разделение SNI", "ByeDPI: split SNI", "--split 1+h --disorder 1+h"),
            Strategy.bye("bd_fake_split", "ByeDPI: поддельный пакет и разделение", "ByeDPI: fake packet and split", "--fake -1 --ttl 6 --split 1+s --tlsrec 1+s"),
            Strategy.bye("bd_auto_fake", "ByeDPI: авто с поддельным пакетом", "ByeDPI: auto with fake packet", "--disorder 1 --auto=torst,redirect,ssl_err --fake -1 --ttl 8 --tlsrec 1+s")));

    /** Способы, которые есть в этой сборке: способы ByeDPI — только если ByeDPI в ней есть. */
    public static List<Strategy> available(boolean byedpi) {
        List<Strategy> out = new ArrayList<Strategy>();
        for (Strategy s : STRATEGIES) {
            if (byedpi || !s.isByeDpi()) {
                out.add(s);
            }
        }
        return out;
    }

    /** Параметры ByeDPI одной строкой → список (без кавычек и опасных знаков — их и нет в наборах). */
    public static List<String> byedpiArgs(String args) {
        List<String> out = new ArrayList<String>();
        for (String a : args.trim().split("\\s+")) {
            if (!a.isEmpty() && a.matches("[-A-Za-z0-9+=.,:/_]+")) {
                out.add(a);
            }
        }
        return out;
    }

    public static final String OUTBOUND = "dpi";

    public static Strategy find(String id) {
        for (Strategy s : STRATEGIES) {
            if (s.id.equals(id)) {
                return s;
            }
        }
        return null;
    }

    /** Выход «напрямую с дроблением». С новых версий ядра дробление задаётся в finalmask.
     * Способ ByeDPI — выход SOCKS5 на локальный ByeDPI (byedpiPort). */
    public static Map<String, Object> outbound(Strategy s, String tag, String coreVersion, int byedpiPort) {
        if (s.isByeDpi()) {
            // 1.39.3: адрес сайта узнаёт ядро своим DNS (targetStrategy) и отдаёт ByeDPI готовый IP —
            // отдельной программе ByeDPI на Android узнать имя сайта не у кого
            return Json.obj("tag", tag, "protocol", "socks", "settings", Json.obj("servers",
                    Json.arr(Json.obj("address", "127.0.0.1", "port", (long) byedpiPort))));
        }
        return outbound(s, tag, coreVersion);
    }

    public static Map<String, Object> outbound(Strategy s, String tag, String coreVersion) {
        Map<String, Object> ob = Json.obj("tag", tag, "protocol", "freedom");
        if (XrayConfig.atLeast(XrayConfig.version(coreVersion), XrayConfig.FINALMASK_MIN)) {
            ob.put("settings", Json.obj());
            // 1.39.3: в Xray 26 адрес для freedom узнаётся по sockopt.domainStrategy (settings.domainStrategy
            // устарел); без этого на Android ядро спрашивает системный DNS, которого у него нет, — «время вышло»
            ob.put("streamSettings", Json.obj("sockopt", Json.obj("TcpNoDelay", true), "finalmask",
                    Json.obj("tcp", Json.arr(Json.obj("type", "fragment", "settings", Json.obj("packets", s.packets,
                            "lengths", Json.arr(s.length), "delays", Json.arr(s.interval)))))));
        } else {
            ob.put("settings", Json.obj("fragment", Json.obj("packets", s.packets, "length", s.length, "interval", s.interval)));
            ob.put("streamSettings", Json.obj("sockopt", Json.obj("TcpNoDelay", true)));
        }
        return ob;
    }

    /** 1.39.3: контрольные сайты, которые у провайдера точно открываются: если и они не открылись временным
     *  ядром — сломана сама проверка (или сеть), а не «ни один способ не помог». В самопроверке подменяется. */
    public static String[] CONTROL = {"https://ya.ru/", "https://vk.com/", "https://www.gstatic.com/generate_204"};

    /** Простой выход «напрямую, без хитростей» — для контрольной проверки. */
    public static Map<String, Object> plainOutbound() {
        return Json.obj("tag", "out", "protocol", "freedom", "settings", Json.obj());
    }

    /** Временное ядро для проверки: вход HTTP 127.0.0.1:port → этот выход. 1.39.3: адреса сайтов ядро узнаёт
     *  своим DNS (на Android у ядра нет системного resolv.conf — без этого часть проверок «не отвечала»). */
    public static Map<String, Object> testConfig(Map<String, Object> out, int port) {
        return testConfig(out, port, null);
    }

    /** hosts — адреса сайтов, которые телефон уже узнал сам (имя → IP): ядру не нужно спрашивать DNS. */
    public static Map<String, Object> testConfig(Map<String, Object> out, int port, Map<String, Object> hosts) {
        Map<String, Object> ob = Json.copy(out);
        ob.put("tag", "out");
        // 1.39.3: только во временном ядре проверки (основное подключение не трогаем): адрес сайта ядро узнаёт само —
        // у freedom через sockopt.domainStrategy (Xray 26), у socks к ByeDPI через targetStrategy
        if ("freedom".equals(Json.str(ob, "protocol"))) {
            Map<String, Object> ss = Json.map(ob, "streamSettings");
            ss = ss == null ? new LinkedHashMap<String, Object>() : Json.copy(ss);
            Map<String, Object> so = Json.map(ss, "sockopt");
            so = so == null ? new LinkedHashMap<String, Object>() : Json.copy(so);
            so.put("domainStrategy", "UseIPv4");
            ss.put("sockopt", so);
            ob.put("streamSettings", ss);
        } else if ("socks".equals(Json.str(ob, "protocol"))) {
            ob.put("targetStrategy", "UseIPv4");
        }
        // DNS ядра: обычный (UDP 53), а если его режут или перехватывают — DoH по адресу напрямую (https+local)
        List<Object> dnsServers = Json.arr("77.88.8.8", "1.1.1.1", "https+local://1.1.1.1/dns-query",
                "https+local://8.8.8.8/dns-query", "https+local://77.88.8.8/dns-query");
        return Json.obj("log", Json.obj("loglevel", "none"),
                "dns", hosts == null || hosts.isEmpty()
                        ? Json.obj("queryStrategy", "UseIPv4", "servers", dnsServers)
                        : Json.obj("queryStrategy", "UseIPv4", "hosts", hosts, "servers", dnsServers),
                "inbounds", Json.arr(Json.obj("tag", "in", "listen", "127.0.0.1", "port", port, "protocol", "http",
                        "settings", Json.obj())),
                "outbounds", Json.arr(ob),
                "routing", Json.obj("domainStrategy", "AsIs", "rules", Json.arr(
                        Json.obj("type", "field", "inboundTag", Json.arr("in"), "outboundTag", "out"))));
    }

    /**
     * Что проверяем: адрес и сколько байт нужно скачать. Замедление видно по тому, что страница качается медленно
     * или обрывается; блокировка — по обрыву соединения. В самопроверке подменяется на локальные адреса.
     */
    public static Map<String, String[][]> CHECKS = checks();

    /** Имена сайтов проверки (и контрольных) — чтобы узнать их адреса заранее средствами телефона. */
    public static List<String> checkHosts() {
        Set<String> out = new LinkedHashSet<String>();
        for (String[][] list : CHECKS.values()) {
            for (String[] c : list) {
                out.add(hostOf(c[0]));
            }
        }
        for (String u : CONTROL) {
            out.add(hostOf(u));
        }
        out.remove("");
        return new ArrayList<String>(out);
    }

    static String hostOf(String url) {
        try {
            return new java.net.URL(url).getHost();
        } catch (java.net.MalformedURLException e) {
            return "";
        }
    }

    private static Map<String, String[][]> checks() {
        Map<String, String[][]> m = new LinkedHashMap<String, String[][]>();
        m.put("youtube", new String[][]{{"https://www.youtube.com/", "300000"}, {"https://redirector.googlevideo.com/report_mapping", "1"}});
        m.put("discord", new String[][]{{"https://discord.com/api/v9/experiments", "1"}, {"https://gateway.discord.gg/", "0"}});
        return m;
    }

    /** Медленнее этого (кбит/с) большая страница — «замедлено». 1.39.3: было 1500 — в замер входят соединение и ответ
     *  сервера, и страница YouTube из обычной сети (без всякого замедления) качалась на 1–1,4 Мбит/с: годные способы
     *  отбрасывались. Замедление ТСПУ — это десятки кбит/с или обрыв. */
    public static final long MIN_KBPS = 400;

    /** Открываются ли сервисы через вход 127.0.0.1:proxyPort: {"youtube": {ok, kbps, detail}, …}. */
    public static Map<String, Object> check(int proxyPort, List<String> targets, int timeoutMs) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        for (String t : targets) {
            String[][] list = CHECKS.get(t);
            if (list == null) {
                continue;
            }
            boolean ok = true;
            long kbps = -1;
            String detail = "";
            for (String[] c : list) {
                int need = Integer.parseInt(c[1]);
                try {
                    Http.Response r = Http.probe(c[0], null, timeoutMs, proxyPort, Math.max(need, 1));
                    if (r.status <= 0) {
                        ok = false;
                        detail = Text.t("нет ответа", "no answer");
                    } else if (need > 1000) {
                        long got = r.body.length;
                        long speed = r.ms > 0 ? got * 8 / r.ms : got * 8; // кбит/с
                        kbps = speed;
                        if (got < Math.min(need, 50000)) {
                            ok = false;
                            detail = Text.t("страница не докачалась", "the page did not finish loading");
                        } else if (speed < MIN_KBPS) {
                            ok = false;
                            detail = Text.t("замедлено: ", "throttled: ") + speed + Text.t(" кбит/с", " kbit/s");
                        }
                    }
                } catch (Exception e) {
                    ok = false;
                    detail = Http.human(e);
                }
                if (!ok) {
                    break;
                }
            }
            out.put(t, Json.obj("ok", ok, "kbps", kbps, "detail", detail));
        }
        return out;
    }

    /** 1.39.3: способ годится, если работает YouTube (а если YouTube не выбран — Discord). Раньше нужно было, чтобы
     *  работало всё сразу: Discord в России заблокирован по адресам, и ни один способ не «подбирался» даже там,
     *  где YouTube через него летал. Discord, который этим способом не открылся, просто идёт через VPN. */
    public static boolean allOk(Map<String, Object> res) {
        if (res == null || res.isEmpty()) {
            return false;
        }
        Map<String, Object> main = Json.map(res, res.containsKey("youtube") ? "youtube" : res.keySet().iterator().next());
        return main != null && Json.bool(main, "ok", false);
    }

    /** Сколько сервисов открылось — чем больше, тем лучше способ (как score на ПК). */
    public static int okCount(Map<String, Object> res) {
        int n = 0;
        if (res != null) {
            for (Object v : res.values()) {
                if (Json.bool(Json.map(v), "ok", false)) {
                    n++;
                }
            }
        }
        return n;
    }

    /** Что проверять: YouTube и/или Discord по настройкам (хотя бы YouTube). */
    public static List<String> targets(Map<String, Object> settings) {
        List<String> t = new ArrayList<String>();
        if (Json.bool(settings, "dpi_youtube", true)) {
            t.add("youtube");
        }
        if (Json.bool(settings, "dpi_discord", true)) {
            t.add("discord");
        }
        if (t.isEmpty()) {
            t.add("youtube");
        }
        return t;
    }

    /** Адреса, которые идут напрямую с обходом замедления (YouTube, Discord и свои). */
    public static List<String> domains(Map<String, Object> settings) {
        Set<String> out = new LinkedHashSet<String>();
        if (Json.bool(settings, "dpi_youtube", true)) {
            out.addAll(Services.YOUTUBE_DOMAINS);
        }
        if (Json.bool(settings, "dpi_discord", true) && Json.bool(settings, "dpi_discord_ok", true)) {
            out.addAll(Services.DISCORD_DOMAINS);  // Discord не открылся обходом — пусть идёт через VPN
        }
        if (Json.bool(settings, "dpi_steam", false)) {
            out.addAll(Services.STEAM_DOMAINS);
        }
        List<List<String>> own = Routing.splitEntries(Json.str(settings, "dpi_custom"));
        for (String d : own.get(0)) {
            if (d.startsWith("domain:")) {
                out.add(d.substring(7));
            }
        }
        return new ArrayList<String>(out);
    }
}
