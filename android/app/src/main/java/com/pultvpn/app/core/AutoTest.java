package com.pultvpn.app.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 1.39.3: автопроверка приложения по шагам — для «Проверка как на телефоне.bat» (эмулятор Android на ПК) и для
 * самопроверки. Каждый шаг: {step, state: ok|warn|error|skip, title, detail, ms}. Шаг не роняет остальные.
 * Запрос (req): key — ключ enigma:// или ссылка подписки, links — длинные ключи, steps — какие шаги (по умолчанию все).
 */
public final class AutoTest {

    private AutoTest() {
    }

    public interface Progress {
        void step(String text);

        /** Отчёт после каждого шага — если дальше всё зависнет, уже сделанное не пропадёт. */
        default void partial(Map<String, Object> report) {
        }
    }

    public static Map<String, Object> run(Engine e, Map<String, Object> req, Progress progress) {
        final Map<String, Object> out = new LinkedHashMap<String, Object>();
        final Progress prog = progress;
        List<Object> steps = new ArrayList<Object>() {
            @Override
            public boolean add(Object o) {
                boolean r = super.add(o);
                try {
                    prog.partial(out);
                } catch (RuntimeException ignored) {
                    // отчёт — помощник
                }
                return r;
            }
        };
        out.put("started", System.currentTimeMillis());
        out.put("steps", steps);
        // сторож: если шаг идёт дольше 5 минут — в отчёт стеки всех потоков приложения (где именно зависло)
        final long[] stepAt = {System.currentTimeMillis()};
        final String[] stepName = {""};
        final List<Object> fsteps = steps;
        final Progress inner = progress;
        progress = new Progress() {
            @Override
            public void step(String text) {
                stepAt[0] = System.currentTimeMillis();
                stepName[0] = text;
                inner.step(text);
            }

            @Override
            public void partial(Map<String, Object> report) {
                inner.partial(report);
            }
        };
        final Thread watch = new Thread(new Runnable() {
            @Override
            public void run() {
                boolean dumped = false;
                while (!Thread.currentThread().isInterrupted()) {
                    try {
                        Thread.sleep(10_000);
                    } catch (InterruptedException ie) {
                        return;
                    }
                    if (!dumped && System.currentTimeMillis() - stepAt[0] > 300_000) {
                        dumped = true;
                        StringBuilder b = new StringBuilder();
                        for (Map.Entry<Thread, StackTraceElement[]> t : Thread.getAllStackTraces().entrySet()) {
                            StackTraceElement[] st = t.getValue();
                            boolean ours = false;
                            for (StackTraceElement el : st) {
                                ours |= el.getClassName().startsWith("com.pultvpn") || el.getClassName().startsWith("org.amnezia");
                            }
                            if (!ours) {
                                continue;
                            }
                            b.append("== ").append(t.getKey().getName()).append(" (").append(t.getKey().getState()).append(")\n");
                            for (int i = 0; i < Math.min(st.length, 25); i++) {
                                b.append("  at ").append(st[i]).append("\n");
                            }
                        }
                        fsteps.add(item("hang", "error", "ЗАВИСЛО на шаге «" + stepName[0] + "» больше 5 минут",
                                Text.shorten(b.toString(), 12000), stepAt[0]));
                    }
                }
            }
        }, "autotest-watch");
        watch.setDaemon(true);
        watch.start();
        String key = Json.str(req, "key").trim();
        String links = Json.str(req, "links").trim();
        List<Object> only = Json.list(req, "steps");
        // 1.39.3: состояние как у человека — VPN выключен, «Обход замедлений» с «Работать и без VPN» и т.п.
        if (Json.bool(req, "vpn_off", false) && e.isOn()) {
            progress.step("Выключаю VPN");
            e.disconnect();
            waitIdle(e, 60_000);
        }
        Map<String, Object> dpiSet = Json.map(req, "dpi");
        if (dpiSet != null) {
            progress.step("Настройки обхода: " + dpiSet.keySet());
            e.setDpi(dpiSet);
            waitIdle(e, 120_000);
        }

        // 1. подписка или ключи
        if (want(only, "import")) {
            progress.step("Добавляю подписку и ключи");
            long t0 = System.currentTimeMillis();
            try {
                if (!key.isEmpty()) {
                    try {
                        e.addSubscription(key, "Автопроверка");
                    } catch (Subscription.SubError se) {
                        if (!se.getMessage().contains("уже") && !se.getMessage().contains("already")) {
                            throw se;
                        }
                    }
                    waitIdle(e, 180_000);
                }
                if (!links.isEmpty()) {
                    e.addServers(links);
                    waitIdle(e, 60_000);
                }
                List<Object> subs = Json.list(e.settings, "subscriptions");
                StringBuilder d = new StringBuilder();
                boolean bad = false;
                for (Object o : subs) {
                    Map<String, Object> s = Json.map(o);
                    String err = Json.str(s, "error");
                    bad |= !err.isEmpty();
                    d.append(err.isEmpty() ? "подписка: серверов " + Json.num(s, "count", 0) : "подписка: " + err).append("; ");
                }
                int n = servers(e).size();
                steps.add(item("import", n == 0 ? "error" : bad ? "warn" : "ok", "Серверов в приложении: " + n,
                        d.toString(), t0));
            } catch (Exception ex) {
                steps.add(item("import", "error", "Подписка или ключи не добавились", Http.human(ex), t0));
            }
        }

        // 2. все серверы
        if (want(only, "servers")) {
            progress.step("Проверяю все серверы");
            long t0 = System.currentTimeMillis();
            try {
                e.testServers(true);
                int ok = 0;
                StringBuilder d = new StringBuilder();
                for (Object o : servers(e)) {
                    Map<String, Object> s = Json.map(o);
                    boolean good = Json.bool(s, "ok", false);
                    ok += good ? 1 : 0;
                    d.append(good ? "✓ " : "✗ ").append(Json.str(s, "name"));
                    Object ping = s.get("ping");
                    if (good && ping != null) {
                        d.append(" ").append(ping).append(" мс");
                    } else if (!Json.str(s, "error").isEmpty()) {
                        d.append(" — ").append(Json.str(s, "error"));
                    }
                    d.append("\n");
                }
                int all = servers(e).size();
                steps.add(item("servers", all == 0 ? "skip" : ok == 0 ? "error" : ok < all ? "warn" : "ok",
                        "Серверы отвечают: " + ok + " из " + all, d.toString().trim(), t0));
            } catch (Exception ex) {
                steps.add(item("servers", "error", "Проверка серверов упала", trace(ex), t0));
            }
        }

        final boolean[] vpnData = {false};  // данные через VPN шли (иначе проверки «вместе с VPN» бессмысленны)
        // 3. подключение VPN и данные через него
        if (want(only, "connect")) {
            progress.step("Подключаю VPN");
            long t0 = System.currentTimeMillis();
            try {
                e.markUser();
                e.connectFlow();
                boolean on = e.isOn();
                String detail = "";
                for (Object o : servers(e)) {
                    if (Json.bool(Json.map(o), "current", false)) {
                        detail = Json.str(Json.map(o), "name");
                    }
                }
                if (on) {
                    Map<String, Object> dc = e.dataNow();
                    boolean data = Json.bool(dc, "ok", false);
                    vpnData[0] = data;
                    steps.add(item("connect", data ? "ok" : "error", data ? "VPN подключён, данные идут ("
                                    + Json.num(dc, "ms", 0) + " мс)" : "VPN подключён, но данные не идут", detail
                                    + (data ? "" : " — " + Json.str(dc, "error")), t0));
                } else {
                    steps.add(item("connect", "error", "VPN не подключился", Json.str(e.state(), "message"), t0));
                }
            } catch (Exception ex) {
                steps.add(item("connect", "error", "VPN не подключился", Http.human(ex), t0));
            }
        }

        // 3б. сайты через VPN: Telegram, YouTube, Discord, Google — открываются ли целиком
        if (want(only, "sites") && e.isOn()) {
            progress.step("Открываю сайты через VPN");
            long t0 = System.currentTimeMillis();
            String[][] sites = {{"Telegram", "https://telegram.org/"}, {"Telegram API", "https://api.telegram.org/"},
                    {"YouTube", "https://www.youtube.com/"}, {"Discord", "https://discord.com/"},
                    {"Google", "https://www.google.com/generate_204"}};
            int ok = 0;
            StringBuilder d = new StringBuilder();
            waitIdle(e, 60_000);  // фоновые задачи после подключения (проверка серверов) — не мешают замеру
            for (String[] site : sites) {
                String why = "";
                for (int attempt = 0; attempt < 2; attempt++) {
                    try {
                        Http.Response r = Http.request(site[1], null, 15000, e.appPortForTest(), 1 << 20);
                        boolean good = r.status > 0 && r.status < 500;
                        ok += good ? 1 : 0;
                        why = "";
                        d.append(good ? "✓ " : "✗ ").append(site[0]).append(" — ответ ").append(r.status)
                                .append(attempt > 0 ? " (со 2-й попытки)" : "").append("\n");
                        break;
                    } catch (Exception ex) {
                        why = Http.human(ex) + " [VPN: " + Json.str(e.state(), "status") + "]";
                        try {
                            Thread.sleep(2000);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                }
                if (!why.isEmpty()) {
                    d.append("✗ ").append(site[0]).append(" — ").append(why).append("\n");
                }
            }
            steps.add(item("sites", ok == sites.length ? "ok" : ok == 0 ? "error" : "warn",
                    "Сайты через VPN: " + ok + " из " + sites.length, d.toString().trim(), t0));
        }

        // 3б2. 1.39.3: каждый сервер по очереди (основной вход, XHTTP, свой протокол TCP/HTTP/HTTPS/UDP/QUIC) —
        // переключение на ходу и данные через него; затем снова автовыбор
        if (want(only, "each") && e.isOn()) {
            progress.step("Переключаю серверы по очереди");
            long t0 = System.currentTimeMillis();
            StringBuilder d = new StringBuilder();
            int ok = 0;
            int n = 0;
            for (Object o : servers(e)) {
                Map<String, Object> srv = Json.map(o);
                String sk = Json.str(srv, "key");
                String proto = (Json.str(srv, "protocol") + " " + Json.str(srv, "kind")).toLowerCase();
                if (sk.isEmpty() || proto.contains("awg") || proto.contains("amnezia") || proto.contains("wireguard")
                        || Json.str(srv, "name").contains("WARP") || !Json.bool(srv, "usable", true)) {
                    continue;
                }
                n++;
                e.select(sk);
                waitIdle(e, 60_000);
                boolean cur = false;
                for (Object x : servers(e)) {
                    cur |= sk.equals(Json.str(Json.map(x), "key")) && Json.bool(Json.map(x), "current", false);
                }
                Map<String, Object> dc = e.isOn() ? e.dataNow() : Json.obj("ok", false, "error", "VPN выключился");
                boolean good = cur && Json.bool(dc, "ok", false);
                ok += good ? 1 : 0;
                d.append(good ? "✓ " : "✗ ").append(Json.str(srv, "name")).append(good ? " — " + Json.num(dc, "ms", 0) + " мс"
                        : " — " + (cur ? Json.str(dc, "error") : "не переключился")).append("\n");
            }
            e.select("");
            waitIdle(e, 60_000);
            steps.add(item("each", n == 0 ? "skip" : ok == n ? "ok" : ok == 0 ? "error" : "warn",
                    "Каждый сервер по очереди: данные идут через " + ok + " из " + n, d.toString().trim(), t0));
        }

        // 3в. WARP: создать (если нет), подобрать обманки, подключиться через WARP и проверить данные
        if (want(only, "warp")) {
            progress.step("WARP: создаю и проверяю");
            long t0 = System.currentTimeMillis();
            StringBuilder d = new StringBuilder();
            String state = "ok";
            String title;
            try {
                Server w = e.ownWarp();
                if (w == null) {
                    w = e.createWarp();
                    d.append("создан\n");
                }
                Server picked = null;
                try {
                    picked = e.warpPick();
                } catch (Exception ex) {
                    d.append("подбор обманок: ").append(Http.human(ex)).append("\n");
                }
                d.append(picked != null ? "обманки подобраны — данные через WARP (ядро Xray) идут\n"
                        : "ни один набор обманок не пропустил данные (ядро Xray)\n");
                // включение WARP самим приложением (AmneziaWG внутри приложения): трафик телефона идёт в туннель,
                // проверка — страница Cloudflare «trace» должна сказать warp=on
                boolean was = e.isOn();
                if (!e.awgInApp()) {
                    d.append("в этой сборке нет своего AmneziaWG\n");
                    state = "warn";
                } else {
                    final Engine fe = e;
                    final Server fw = w;
                    final StringBuilder fd = new StringBuilder();
                    final String[] fstate = {state};
                    final boolean fpicked = picked != null;
                    Thread wt = new Thread(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                fe.awgConnect(fw.key());
                                waitIdle(fe, 180_000);  // с перебором обманок включение идёт дольше
                                boolean up = !fe.awgOn().isEmpty();
                                String trace = "";
                                if (up) {
                                    Thread.sleep(1500);
                                    for (int i = 0; i < 3 && !trace.contains("warp="); i++) {
                                        try {
                                            Http.Response r = Http.request("https://www.cloudflare.com/cdn-cgi/trace", null, 15000, 0, 8192);
                                            trace = new String(r.body, "UTF-8");
                                        } catch (Exception ex) {
                                            trace = Http.human(ex);
                                            Thread.sleep(2000);
                                        }
                                    }
                                }
                                boolean warpOn = trace.contains("warp=on") || trace.contains("warp=plus");
                                fd.append(!up ? "WARP (AmneziaWG в приложении) не включился\n" : warpOn
                                        ? "WARP включён в приложении: трафик идёт через Cloudflare (warp=on)\n"
                                        : "WARP включён, но трафик не через Cloudflare: " + Text.shorten(trace.replace('\n', ' '), 200) + "\n");
                                if (!warpOn) {
                                    fstate[0] = fpicked ? "warn" : "error";
                                }
                            } catch (Exception ex) {
                                fd.append("включение WARP: ").append(Http.human(ex)).append("\n");
                                fstate[0] = fpicked ? "warn" : "error";
                            }
                        }
                    }, "autotest-warp");
                    wt.setDaemon(true);
                    wt.start();
                    wt.join(240_000);
                    if (wt.isAlive()) {
                        // завис — показываем, где именно (это и есть причина), и идём дальше
                        StringBuilder st = new StringBuilder();
                        for (StackTraceElement el : wt.getStackTrace()) {
                            st.append("  at ").append(el).append("\n");
                        }
                        fd.append("ЗАВИС больше 2,5 минут при включении WARP внутри приложения. Где:\n").append(Text.shorten(st.toString(), 2500));
                        fstate[0] = "error";
                        wt.interrupt();
                    }
                    d.append(fd);
                    state = fstate[0];
                    try {
                        e.awgDisconnect();
                        if (was) {
                            e.connectFlow();
                        }
                    } catch (Exception ignored) {
                        // вернуть как было — по возможности
                    }
                }
                if (picked == null && "ok".equals(state)) {
                    state = "warn";
                }
                title = "ok".equals(state) ? "WARP работает" : "warn".equals(state) ? "WARP работает частично" : "WARP не работает";
            } catch (Exception ex) {
                state = "error";
                title = "WARP не создался";
                d.append(Http.human(ex));
            }
            steps.add(item("warp", state, title, d.toString().trim(), t0));
        }

        // 4. обход замедлений
        if (want(only, "dpi")) {
            progress.step("Подбираю обход замедлений");
            long t0 = System.currentTimeMillis();
            try {
                String control = e.dpiControl();
                if (!control.isEmpty()) {
                    steps.add(item("dpi", "error", "Ядро проверки не выходит в интернет напрямую", control, t0));
                } else {
                    e.dpiPickFlow(false);
                    boolean ok = Json.bool(e.settings, "dpi_ok", false);
                    StringBuilder d = new StringBuilder();
                    for (Object o : Json.list(e.settings, "dpi_results")) {
                        Map<String, Object> r = Json.map(o);
                        d.append(Json.bool(r, "ok", false) ? "✓ " : "✗ ").append(Json.str(r, "id")).append(" — ")
                                .append(Json.str(r, "detail")).append("\n");
                    }
                    String state = ok ? "ok" : "warn";
                    waitIdle(e, 60_000);  // ядро после подбора перезапускается — ждём
                    if (ok && vpnData[0] && !e.isOn()) {
                        d.append("✗ вместе с VPN: VPN выключился после подбора обхода\n");
                        state = "error";
                    } else if (ok && vpnData[0]) {
                        // 1.39.3: обход вместе с VPN — YouTube идёт через выход «обход», остальное через сервер; оба
                        // должны открываться
                        for (String[] site : new String[][]{{"YouTube", "https://www.youtube.com/"}, {"Telegram", "https://telegram.org/"}}) {
                            String r = "";
                            for (int a = 0; a < 2 && !r.startsWith("ответ"); a++) {
                                try {
                                    r = "ответ " + Http.request(site[1], null, 15000, e.appPortForTest(), 1 << 20).status;
                                } catch (Exception ex) {
                                    r = Http.human(ex);
                                    Thread.sleep(2000);
                                }
                            }
                            boolean good = r.startsWith("ответ");
                            d.append(good ? "✓ " : "✗ ").append("вместе с VPN: ").append(site[0]).append(" — ").append(r).append("\n");
                            if (!good) {
                                state = "error";
                            }
                        }
                    }
                    steps.add(item("dpi", state, ok ? "Обход подобран: " + Json.str(e.settings, "dpi_strategy")
                            : "Ни один способ обхода не помог", d.toString().trim(), t0));
                }
            } catch (Exception ex) {
                steps.add(item("dpi", "warn", "Обход замедлений", Http.human(ex), t0));
            }
        }

        // 5. полная проверка (звенья, скорость, WARP)
        if (want(only, "full")) {
            progress.step("Полная проверка: звенья, скорость, WARP");
            long t0 = System.currentTimeMillis();
            try {
                e.debugFullFlow();
                StringBuilder d = new StringBuilder();
                for (Object o : Json.list(e.lastDebug(), "items")) {
                    Map<String, Object> it = Json.map(o);
                    d.append("[").append(Json.str(it, "state")).append("] ").append(Json.str(it, "title"));
                    if (!Json.str(it, "detail").isEmpty()) {
                        d.append(" — ").append(Json.str(it, "detail"));
                    }
                    d.append("\n");
                }
                String broken = Json.str(e.lastDebug(), "broken");
                steps.add(item("full", broken.isEmpty() ? "ok" : "warn", broken.isEmpty() ? "Полная проверка: без обрывов"
                        : "Полная проверка: обрыв — " + broken, d.toString().trim(), t0));
            } catch (Exception ex) {
                steps.add(item("full", "error", "Полная проверка упала", trace(ex), t0));
            }
        }

        // 6. ошибки программы, записанные за время проверки и раньше
        if (e.errors() != null) {
            StringBuilder d = new StringBuilder();
            int n = 0;
            int hard = 0;
            for (Map<String, Object> r : e.errors().recent(10)) {
                n++;
                String k = Json.str(r, "kind");
                hard += k.equals("problem") || k.equals("check") ? 0 : 1;  // сеть и проверки — не ошибки кода
                d.append("[").append(k).append("] ");
                d.append(Json.str(r, "title")).append(" @ ").append(Json.str(r, "where")).append("\n")
                        .append(Text.shorten(Json.str(r, "trace"), 1500)).append("\n\n");
            }
            steps.add(item("bugs", n == 0 ? "ok" : hard == 0 ? "warn" : "error", n == 0 ? "Ошибок программы не записано"
                            : "Записано в журнале ошибок: " + n + " (ошибок кода и вылетов: " + hard + ")",
                    d.toString().trim(), System.currentTimeMillis()));
        }
        List<String> log = e.logLines();
        out.put("log", new ArrayList<Object>(log.subList(Math.max(0, log.size() - 150), log.size())));
        out.put("finished", System.currentTimeMillis());
        watch.interrupt();
        return out;
    }

    /** Отчёт текстом — для окна и файла на Рабочем столе. */
    public static String text(Map<String, Object> rep) {
        StringBuilder b = new StringBuilder();
        List<Object> steps = Json.list(rep, "steps");
        // копия: сторож может дописать шаг, пока отчёт пишется
        for (Object o : steps == null ? new ArrayList<Object>() : new ArrayList<Object>(steps)) {
            Map<String, Object> s = Json.map(o);
            if (s == null) {
                continue;
            }
            String st = Json.str(s, "state");
            b.append(st.equals("ok") ? "[ OK ] " : st.equals("warn") ? "[ !! ] " : st.equals("skip") ? "[ -- ] " : "[ОШИБКА] ")
                    .append(Json.str(s, "title")).append("  (").append(Json.num(s, "ms", 0) / 1000).append(" с)\n");
            String d = Json.str(s, "detail");
            if (!d.isEmpty()) {
                for (String line : d.split("\n")) {
                    b.append("        ").append(line).append("\n");
                }
            }
        }
        List<Object> log = Json.list(rep, "log");
        if (log == null) {
            return b.toString(); // отчёт ещё не закончен — журнал допишется в конце
        }
        b.append("\n--- журнал приложения (последние строки) ---\n");
        for (Object l : log) {
            b.append(l).append("\n");
        }
        return b.toString();
    }

    private static boolean want(List<Object> only, String step) {
        return only == null || only.isEmpty() || only.contains(step);
    }

    private static List<Object> servers(Engine e) {
        return Json.list(e.state(), "servers");
    }

    static void waitIdle(Engine e, long maxMs) {
        long until = System.currentTimeMillis() + maxMs;
        try {
            Thread.sleep(300);
            while (System.currentTimeMillis() < until && e.busy()) {
                Thread.sleep(250);
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    private static Map<String, Object> item(String step, String state, String title, String detail, long t0) {
        return Json.obj("step", step, "state", state, "title", title, "detail", detail == null ? "" : detail,
                "ms", System.currentTimeMillis() - t0);
    }

    private static String trace(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return Text.shorten(w.toString(), 2000);
    }
}
