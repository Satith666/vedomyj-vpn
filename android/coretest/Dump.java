import com.pultvpn.app.core.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Сверка с программой для Windows: разбор ссылок, правил и ссылок своего сервера (вывод — JSON по строке). */
public class Dump {
    public static void main(String[] a) throws Exception {
        BufferedReader r = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = new PrintStream(System.out, true, "UTF-8");
        String mode = a[0];
        if (mode.equals("dpitest")) {
            // 1.39.3: конфиг временного ядра проверки обхода — CI запускает его настоящим Xray со сломанным системным DNS
            // (как у ядра на Android): Dump dpitest <порт> <plain|id способа> <hosts|nohosts>
            int port = Integer.parseInt(a[1]);
            Map<String, Object> ob = a[2].equals("plain") ? Dpi.plainOutbound() : Dpi.outbound(Dpi.find(a[2]), "out", "26.11.9", 0);
            Map<String, Object> hosts = new LinkedHashMap<String, Object>();
            if (a[3].equals("hosts")) {
                for (String h : Dpi.checkHosts()) {
                    List<Object> ips = new ArrayList<Object>();
                    try {
                        for (java.net.InetAddress ad : java.net.InetAddress.getAllByName(h)) {
                            if (ad instanceof java.net.Inet4Address) {
                                ips.add(ad.getHostAddress());
                            }
                        }
                    } catch (Exception ignored) {
                        // нет — ядро спросит свой DNS
                    }
                    if (!ips.isEmpty()) {
                        hosts.put(h, ips);
                    }
                }
            }
            PrintStream o = new PrintStream(System.out, true, "UTF-8");
            o.println(Json.write(Dpi.testConfig(ob, port, hosts)));
            return;
        }
        String line;
        StringBuilder updIn = new StringBuilder();
        StringBuilder famIn = new StringBuilder();
        while ((line = r.readLine()) != null) {
            if (mode.equals("familyopen")) {
                famIn.append(line).append('\n');
                continue;
            }
            if (mode.equals("updateverify")) {
                updIn.append(line);
                continue;
            }
            if (mode.equals("proxies")) {
                try {
                    out.println(Json.canonical(Proxies.parse(line, "auto")));
                } catch (Proxies.ProxyError e) {
                    out.println("\"bad\"");
                }
                continue;
            }
            if (mode.equals("siteentry")) {
                out.println(Json.canonical(Routing.siteEntry(line)));
                continue;
            }
            if (mode.equals("links")) {
                Server s = Links.parseLink(line);
                if (s == null) { out.println("null"); continue; }
                Map<String, Object> m = Json.obj("name", s.name, "protocol", s.protocol, "address", s.address,
                        "port", s.port, "outbound", s.outbound, "supported", s.supported, "insecure", s.insecure,
                        "stub", s.stub, "kind", Links.kindOf(s), "connkey", s.connKey());
                out.println(Json.canonical(m));
            } else if (mode.equals("routing")) {
                try {
                    String[] e = Routing.normalizeEntry(line);
                    out.println(e == null ? "null" : Json.canonical(Json.arr(e[0], e[1])));
                } catch (IllegalArgumentException e) {
                    out.println("\"bad\"");
                }
            } else if (mode.equals("sub")) {
                StringBuilder all = new StringBuilder(line);
                String l2;
                while ((l2 = r.readLine()) != null) all.append('\n').append(l2);
                Subscription s = Subscription.parseBody(all.toString());
                List<Object> names = new ArrayList<Object>();
                for (Server x : s.servers) names.add(Json.arr(x.name, x.protocol, x.supported, x.stub, x.insecure));
                out.println(Json.canonical(names));
            }
        }
        if (mode.equals("listsinstall")) {
            // 1.34: a[1] — папка с файлами из dump.py listspkg, a[2] — открытый ключ (модуль)
            File dir = new File(a[1]);
            StringBuilder res = new StringBuilder();
            String[][] cases = {{"good.zip", a[2]}, {"unsigned.zip", a[2]}, {"tampered.zip", ""}, {"unsigned.zip", ""}};
            for (String[] c : cases) {
                File assets = new File(dir, "assets-" + c[0] + "-" + c[1].length());
                try {
                    GeoFile.Info i = GeoFile.install(new File(dir, c[0]), assets, c[1], 65537);
                    long n = new File(assets, "geosite.dat").length();
                    res.append(c[0]).append(":ok ").append(i.date).append(i.trusted ? " signed " : " ").append(n).append("; ");
                } catch (Engine.UserError e) {
                    res.append(c[0]).append(":no; ");
                }
            }
            out.println(res.toString().trim());
        }
        if (mode.equals("updateverify")) {
            Map<String, Object> v = Json.parseObject(updIn.toString());
            Map<String, Object> ok = Update.unpack(Json.map(v, "signed"), Json.str(v, "n"), Json.num(v, "e", 65537));
            Map<String, Object> bad = Update.unpack(Json.map(v, "forged"), Json.str(v, "n"), Json.num(v, "e", 65537));
            out.println((ok == null ? "bad" : "ok " + Json.str(ok, "version") + " " + Json.str(ok, "notes")) + " | " + (bad == null ? "forged rejected" : "FORGED ACCEPTED"));
        }
        if (mode.equals("vps")) {
            out.print(Vps.script());
        }
        if (mode.equals("vpsv6")) { // 1.38.3: ссылки своего сервера и IPv6 — как vps.make_links
            String vr = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|ab12|cd34ef";
            for (String extra : new String[]{"", "|2001:4860:4860::8888", "|2A01:4F8::1", "|fd00::1", "|::1", "|fe80::1",
                    "|1.2.3.4", "|2001:db8::x", "|3fff::1", "|4000::1"}) {
                try {
                    for (String l : Vps.makeLinks("203.0.113.7", vr + extra, "Мой")) out.println(l);
                } catch (Vps.VpsError e) {
                    out.println("ERR");
                }
                out.println("--");
            }
            for (String u : new String[]{"26.1.1|26.2.0", "26.1.1|26.2.0|2001:4860:4860::8888", "26.1.1|26.2.0|fd00::1", "x|y"}) {
                try {
                    out.println(String.join(",", Vps.parseUpdate(u)));
                } catch (Vps.VpsError e) {
                    out.println("ERR");
                }
            }
        }
        if (mode.equals("sched")) {
            String key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            Schedule.Drbg drbg = new Schedule.Drbg(Schedule.key(key), "x");
            int[] ns = {1, 2, 3, 7, 100, 1000, 65536, 99991, 2147483647};
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < ns.length; i++) {
                sb.append(i == 0 ? "" : ",").append(drbg.next(ns[i]));
            }
            out.println(sb);
            for (long day = 20000; day <= 20002; day++) {
                out.println(Json.canonical(Schedule.dialectFor(key, day)));
            }
            Map<String, Object> sc = new java.util.LinkedHashMap<String, Object>();
            sc.put("key", key);
            sc.put("uid", "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab");
            sc.put("pw", "kAbcdefghijklmnopqrstuvwx_-1");
            sc.put("enc", "mlkem768x25519plus.native.0rtt.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf");
            sc.put("ports", Json.parse("[[40001,40002,40003],[41001,41002,41003],[42001,42002,42003]]"));
            sc.put("kp", 45555L);
            sc.put("until", 20001L);
            sc.put("knock", Boolean.TRUE);
            for (long day = 20000; day <= 20001; day++) {
                for (String link : Schedule.linksFor(sc, "203.0.113.5", "VPS", day)) {
                    out.println(link);
                }
            }
            out.println(Schedule.effectiveDay(sc, 20005L * 86400 + 7200) + " " + Schedule.dayOf(20000L * 86400 + 3599) + " " + Schedule.slot(-1));
            byte[] nonce = new byte[16];
            for (int i = 0; i < 16; i++) {
                nonce[i] = (byte) i;
            }
            byte[] pkt = Schedule.knockPacket(key, 1767225600L, nonce);
            StringBuilder hx = new StringBuilder();
            for (byte b : pkt) {
                hx.append(String.format("%02x", b & 0xff));
            }
            out.println(hx);
            String good = "{\"key\":\"" + key + "\",\"uid\":\"3f1c2a9e-1b2c-4d5e-8f90-1234567890ab\",\"pw\":\"kAbcdefghijklmnopqrstuvwx_-1\","
                    + "\"enc\":\"mlkem768x25519plus.native.0rtt.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf\","
                    + "\"ports\":[[40001,40002,40003],[41001,41002,41003],[42001,42002,42003]],\"kp\":45555,\"until\":20001,\"knock\":true,"
                    + "\"name\":\"  Мой VPS  \",\"host\":\"203.0.113.5\"}";
            Map<String, Object> g = Json.map(Json.parse(good));
            List<Object> list = new ArrayList<Object>();
            list.add(g);
            Object[][] bads = {{"key", "zz"}, {"ports", Json.parse("[[1,2,3],[4,5,6]]")}, {"kp", 70000L}, {"knock", 1L},
                    {"host", "a b"}, {"enc", "x"}, {"until", Boolean.TRUE}};
            for (Object[] kb : bads) {
                Map<String, Object> m = new java.util.LinkedHashMap<String, Object>(g);
                m.put((String) kb[0], kb[1]);
                list.add(m);
            }
            list.add("x");
            Map<String, Object> data = new java.util.LinkedHashMap<String, Object>();
            data.put("format", Share.FORMAT);
            data.put("settings", new java.util.LinkedHashMap<String, Object>());
            data.put("sched", list);
            out.println(Json.canonical(Json.list(Share.parse(data), "sched")));
            return;
        }
        if (mode.equals("vproto")) {
            final int[] c = {0};
            Warp.Rnd rnd = n -> {
                c[0]++;
                return (int) ((c[0] * 7919L) % n);
            };
            String uid = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab", pw = "kAbcdefghijklmnopqrstuvwx_-1";
            String enc = "mlkem768x25519plus.native.0rtt.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf";
            for (int i = 0; i < 6; i++) {
                Map<String, Object> d = Dialect.make(rnd);
                out.println(Json.canonical(d));
                out.print(Dialect.request(d) + Dialect.response(d));
            }
            Map<String, Object> d = Dialect.make(rnd);
            out.println(Json.canonical(Dialect.mask(d, pw)));
            Object[][] bads = {{"host", "a.b.c;reboot"}, {"path", "/x y"}, {"ua", "x\r\nEvil: 1"}, {"query", "a=$(id)"},
                    {"server", "nginx\r\n"}, {"ctype", "text/html\n"}, {"padMin", 50L}, {"padMax", -1L}};
            for (Object[] kb : bads) {
                Map<String, Object> dd = new java.util.LinkedHashMap<String, Object>(d);
                dd.put((String) kb[0], kb[1]);
                try {
                    Dialect.check(dd);
                    out.println("accepted");
                } catch (IllegalArgumentException e) {
                    out.println("bad");
                }
            }
            Object[][] bads2 = {{"rtpPt", 95L}, {"rtpPt", Boolean.TRUE}, {"hop", 20500L}, {"hop", 40000L}, {"encPad", "50-1-2.1-0-1"},
                    {"encPad", "100-1-2;id"}, {"xpad", "1-2-3"}, {"ssrcC", "zz000000"}};
            for (Object[] kb : bads2) {
                Map<String, Object> dd = new java.util.LinkedHashMap<String, Object>(d);
                dd.put((String) kb[0], kb[1]);
                try {
                    Dialect.check(dd, true);
                    out.println("accepted");
                } catch (IllegalArgumentException e) {
                    out.println("bad");
                }
            }
            Map<String, Object> old26 = new java.util.LinkedHashMap<String, Object>();
            for (String k : new String[]{"path", "query", "host", "ua", "server", "ctype", "padMin", "padMax"}) {
                old26.put(k, d.get(k));
            }
            out.println(Json.canonical(Dialect.check(old26)));
            try {
                Dialect.check(old26, true);
                out.println("accepted");
            } catch (IllegalArgumentException e) {
                out.println("bad");
            }
            out.println(Dialect.hopRange(d));
            out.println(Json.canonical(Dialect.udpMask(d, pw, false, "")));
            out.println(Json.canonical(Dialect.udpMask(d, pw, true, "203.0.113.10")));
            out.println(Json.canonical(Dialect.udpMask(d, pw, true, "vpn.example.org")));
            out.println(Json.canonical(Dialect.xhttpServer(d)));
            out.println(Json.canonical(Dialect.xhttpExtra(d)));
            out.println(Json.canonical(Vps.protoServerConfig(d, uid, pw)));
            out.print(Vps.protoScript(d, uid, pw));
            out.print(Vps.protoScript(d, uid, pw, "vpc0"));
            Map<String, Object> badHost = new java.util.LinkedHashMap<String, Object>(d);
            badHost.put("host", "x;y");
            Map<String, Object> badHop = new java.util.LinkedHashMap<String, Object>(d);
            badHop.put("hop", 20001L);
            Object[][] args = {{d, "x;reboot", pw}, {d, uid, "$(reboot)aaaaaaaaaaaa"}, {badHost, uid, pw}, {badHop, uid, pw}, {old26, uid, pw}};
            for (Object[] pa : args) {
                try {
                    @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) pa[0];
                    Vps.protoScript(m, (String) pa[1], (String) pa[2]);
                    out.println("accepted");
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            try {
                Vps.protoScript(d, uid, pw, "eth0;id");
                out.println("accepted");
            } catch (Vps.VpsError e) {
                out.println("bad");
            }
            enc = "mlkem768x25519plus.random.0rtt.100-111-1111.75-0-111.50-0-3333.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf";
            Vps.ProtoResult res = null;
            for (String rr : new String[]{"80|26.11.9|" + enc, "80|26.11.9", "22|26.11.9|" + enc, "8080|x|" + enc, "8080|26.11.9|" + enc + ";id",
                    "8080|8880|3478|21000|26.11.9|" + enc, "8080|8880|3478|0|26.11.9|" + enc, "80|80|3478|0|26.11.9|" + enc,
                    "80|8080|53|0|26.11.9|" + enc, "80|8080|3478|20500|26.11.9|" + enc, "80|8080|3478|0|26.11.9|" + enc + " x"}) {
                try {
                    Vps.ProtoResult x = Vps.parseProtoResult(rr);
                    out.println(x.tcp + " " + x.http + " " + x.udp + " " + x.hop + " " + x.ver + " " + x.enc);
                    if (x.hop == 21000) {
                        res = x;
                    }
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            for (String host : new String[]{"203.0.113.10", "vpn.example.org", "2001:db8::1"}) {
                for (String[] kl : Vps.makeProtoLinks(host, res, uid, d, pw, "Germany · Свой протокол")) {
                    out.println(kl[0] + " " + kl[1]);
                    Server srv = Links.parseLink(kl[1]);
                    out.println(Json.canonical(srv.outbound));
                    out.println(Dialect.kind(srv) + " " + (Dialect.isVproto(srv) ? "True" : "False") + " " + (srv.insecure ? "True" : "False"));
                    for (String ver : new String[]{"26.9.30", "26.11.9"}) {
                        out.println(Json.canonical(XrayConfig.proxyOutbounds(srv, "proxy", false, ver)));
                    }
                }
            }
            out.println(Vps.makeProtoUdpLink("203.0.113.10", 3478, uid, enc, d, pw, "X", 0));
            out.println(Json.canonical(Dialect.quicMask(d, pw)));
            String pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            Vps.ProtoResult res36 = null;
            for (String rr : new String[]{"8080|8880|3478|21000|26.11.9|" + enc + "|8443|3479|" + pin,
                    "8080|8880|3478|21000|26.11.9|" + enc + "|80|3479|" + pin, "8080|8880|3478|21000|26.11.9|" + enc + "|8443|3478|" + pin,
                    "8080|26.11.9|" + enc + "|8443|3479|" + pin, "8080|8880|3478|21000|26.11.9|" + enc + "|8443|3479|" + pin.substring(0, 63) + "Z"}) {
                try {
                    Vps.ProtoResult x = Vps.parseProtoResult(rr);
                    out.println(x.tcp + " " + x.http + " " + x.udp + " " + x.hop + " " + x.ver + " " + x.https + " " + x.quic + " " + x.pin);
                    res36 = x;
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            for (String host : new String[]{"203.0.113.10", "2001:db8::1"}) {
                java.util.List<String[]> all36 = Vps.makeProtoLinks(host, res36, uid, d, pw, "Germany · Свой протокол");
                for (String[] kl : all36.subList(3, all36.size())) {
                    out.println(kl[0] + " " + kl[1]);
                    Server srv = Links.parseLink(kl[1]);
                    out.println(Json.canonical(srv.outbound));
                    out.println(Dialect.kind(srv) + " " + (Dialect.isVproto(srv) ? "True" : "False") + " " + (srv.insecure ? "True" : "False"));
                    for (String ver : new String[]{"26.9.30", "26.11.9"}) {
                        out.println(Json.canonical(XrayConfig.proxyOutbounds(srv, "proxy", false, ver)));
                    }
                }
            }
            for (String other : new String[]{
                    "vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@203.0.113.10:443?type=xhttp&security=reality&pbk=abc&sni=a.ru&path=%2Fx#R",
                    "vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@203.0.113.10:80?type=kcp#K",
                    "vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@203.0.113.10:80?type=xhttp&security=none&encryption=" + enc + "&mode=packet-up#H"}) {
                out.println("'" + Dialect.kind(Links.parseLink(other)) + "'");
            }
            String link = Vps.makeProtoLink("203.0.113.10", 8080, uid, enc, old26, pw, "Germany · 1.26");
            out.println(link);
            out.println(Dialect.kind(Links.parseLink(link)));
        }
        if (mode.equals("vpsxdns")) {
            String uid = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab", pw = "kAbcdefghijklmnopqrstuvwx_-1";
            String a70 = new String(new char[70]).replace('\0', 'a');
            for (String d : new String[]{"T.Example.RU.", "t.my-site.ru", "т.пример.рф", "example.ru", "t.$(id).ru", "t..ru", "-t.example.ru", a70 + ".ru.ru", ""}) {
                try {
                    out.println(Vps.checkDomain(d));
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            String x25 = new String(new char[25]).replace('\0', 'x'), x35 = new String(new char[35]).replace('\0', 'x'),
                    x50 = new String(new char[50]).replace('\0', 'x');
            for (String d : new String[]{"t.a.ru", "t.example.ru", "t." + x25 + ".ru", "t." + x35 + ".ru", "t." + x50 + ".ru"}) {
                out.println(Links.xdnsMtu(d));
            }
            out.println(Json.canonical(Vps.xdnsServerConfig("t.example.ru", uid, pw)));
            out.print(Vps.xdnsScript("t.example.ru", uid, pw, ""));
            out.print(Vps.xdnsScript("t.example.ru", uid, pw, "vdx0"));
            for (String[] args : new String[][]{{"t.example.ru", "x;reboot", pw, ""}, {"t.example.ru", uid, "$(reboot)aaaaaaaaaaaa", ""}, {"t.example.ru", uid, pw, "eth0;id"}}) {
                try {
                    Vps.xdnsScript(args[0], args[1], args[2], args[3]);
                    out.println("accepted");
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            String enc = "mlkem768x25519plus.native.0rtt.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf";
            for (String rr : new String[]{"5300|26.11.9|" + enc, "5300|26.11.9", "x|26.10.31|" + enc, "5300|$(id)|" + enc, "5300|26.11.9|" + enc + ";id"}) {
                try {
                    Object[] x = Vps.parseXdnsResult(rr);
                    out.println(x[0] + " " + x[1] + " " + x[2]);
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            for (int k = 0; k < 2; k++) {
                List<String> res = k == 0 ? Vps.XDNS_RESOLVERS : java.util.Arrays.asList("127.0.0.1:5454");
                String link = Vps.makeXdnsLink("t.example.ru", uid, pw, enc, "Germany · DNS-туннель", res, k == 0 ? "" : "77.88.8.8");
                out.println(link);
                Server srv = Links.parseLink(link);
                out.println(Json.canonical(srv.outbound));
                out.println((Links.isXdns(srv) ? "True" : "False") + " " + Links.xdnsDomainOf(Json.map(srv.outbound, "streamSettings"))
                        + " " + (srv.insecure ? "True" : "False"));
                for (String ver : new String[]{"26.9.30", "26.10.21", "26.11.9"}) {
                    out.println(Json.canonical(XrayConfig.proxyOutbounds(srv, "proxy", false, ver)));
                }
            }
        }
        if (mode.equals("vpsawg")) {
            final int[] c = {0};
            Warp.Rnd rnd = n -> (int) ((c[0]++ * 7919L) % n);
            String pub = "qgIEo+uU039puNbXT/0Dp83v1gKwmUMtxRlqB1VdrX4=";
            for (int k = 0; k < 3; k++) {
                Map<String, Object> p = Vps.awgParams(rnd);
                out.println(Json.canonical(p));
                out.println(Json.canonical(Vps.checkAwgParams(p)));
            }
            Map<String, Object> p = Vps.awgParams(rnd);
            out.print(Vps.awgScript(pub, 45123, p));
            out.print(Vps.awgPeerScript(pub));
            for (String rr : new String[]{pub + "|45123", pub + "|45123|7", "x|45123", pub + "|80", pub + "|45123|999",
                    pub + "|45123|2|3", pub + "|45123|2|2", pub + "|45123|2|9"}) {
                try {
                    Object[] x = Vps.parseAwgResult(rr);
                    out.println(x[0] + " " + x[1] + " " + x[2] + " " + Vps.awgResultGen(rr));
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            out.print(Vps.awgClientConf("203.0.113.10", 45123, pub, "0DwJdaudL51JBFBTWtyQF+QPxOBERLhw0ye1fXBLjEQ=", 3, p, Warp.DNS_YANDEX_I1));
            Map<String, Object> bad = new LinkedHashMap<String, Object>(p);
            bad.put("H2", p.get("H1"));
            try {
                Vps.checkAwgParams(bad);
                out.println("accepted");
            } catch (Vps.VpsError e) {
                out.println("bad");
            }
        }
        if (mode.equals("vpsbridge")) {
            String good = "vless://3f1c2a9e-1b2c-4d5e-8f90-1234567890ab@203.0.113.10:443?type=tcp&security=reality"
                    + "&pbk=cHVibGljLWtleS1mb3ItdGVzdGluZy1yZWFsaXR5LXh4&fp=chrome&sni=www.microsoft.com&sid=0123456789abcdef&flow=xtls-rprx-vision#x";
            String[] links = {good, good.replace("203.0.113.10", "[2001:db8::7]"), good.replace(":443?", ":8443?").replace("&flow=xtls-rprx-vision", ""),
                    good.replace("3f1c2a9e", "$(id)x"), good.replace("203.0.113.10", "a;b"), good.replace("security=reality", "security=tls"),
                    good.replace("type=tcp", "type=ws"), good.replace("sni=www.microsoft.com", "sni=$HOME"), good.replace(":443?", ":99999?"),
                    good.replace("sid=0123456789abcdef", "sid="), "vmess://abc"};
            for (String l : links) {
                try {
                    out.println(Json.canonical(Vps.parseForward(l)));
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            out.print(Vps.bridgeScript(Vps.parseForward(good), Vps.RU_SNI));
            final int[] cb = {0};
            Warp.Rnd rndb = n -> {
                cb[0]++;
                return (int) ((cb[0] * 7919L) % n);
            };
            Map<String, Object> db = Dialect.make(rndb);
            String pwb = "kAbcdefghijklmnopqrstuvwx_-1", uidb = "3f1c2a9e-1b2c-4d5e-8f90-1234567890ab";
            String encb = "mlkem768x25519plus.random.0rtt.100-111-1111.75-0-111.50-0-3333.zYxW_vUtS-0987654321zyxwvutsrqponmlkjihgf";
            Vps.ProtoResult resb = Vps.parseProtoResult("8080|8880|3478|21000|26.11.9|" + encb + "|8443|3479|"
                    + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            for (String[] kl : Vps.makeProtoLinks("203.0.113.10", resb, uidb, db, pwb, "Main")) {
                try {
                    Map<String, Object> f = Vps.parseForwardProto(kl[1]);
                    out.println(kl[0] + " " + f.get("kind") + " " + f.get("address"));
                    out.print(Vps.bridgeScript(f, Vps.RU_SNI));
                } catch (Vps.VpsError e) {
                    out.println(kl[0] + " bad");
                }
            }
            for (String ln : new String[]{good, "vmess://abc", "hysteria2://x@203.0.113.10:443/?sni=a.ru#h"}) {
                try {
                    Vps.parseForwardProto(ln);
                    out.println("accepted");
                } catch (Vps.VpsError e) {
                    out.println("bad");
                }
            }
            out.println(String.join("\n", Vps.makeLinks("198.51.100.5", "9a9a9a9a-1b2c-4d5e-8f90-1234567890ab|cnUtcHVibGljLWtleS1mb3ItdGVzdGluZy1icmlkZ2V4|fedcba9876543210|0a0b0c0d", "Мост · белые списки", Vps.RU_SNI)));
        }
        if (mode.equals("dns")) {
            for (String h : new String[]{"allvsub.cc", "Sub.Example.COM.", "пример.рф", "a.b.c.d.e"}) {
                StringBuilder hx = new StringBuilder();
                for (byte b : Http.dnsQuery(h.toLowerCase())) hx.append(String.format("%02x", b & 0xFF));
                out.println(hx);
            }
            String resp = "00008180000100030000000007616c6c767375620263630000010001c00c0005000100000e100002c00cc00c000100010000003c0004b9b2d0a0c00c000100010000003c000400000000";
            byte[] d = new byte[resp.length() / 2];
            for (int i = 0; i < d.length; i++) d[i] = (byte) Integer.parseInt(resp.substring(2 * i, 2 * i + 2), 16);
            out.println(Http.dnsAnswers(d));
            out.println(Http.dnsAnswers(java.util.Arrays.copyOf(d, 40)));
        }
        if (mode.equals("vpsextra")) {
            out.print(Vps.statusScript());
            out.print(Vps.friendScript("add", ""));
            out.print(Vps.friendScript("remove", "11111111-2222-3333-4444-555555555555"));
            out.println(Json.canonical(Vps.parseStatus("90061|0.15 0.10 0.05|310/1987|3.1G/25G|123456|654321|active|4|1")));
            out.println(Json.canonical(Vps.parseStatus("x|<b>|9999999999999999999|a;b|-1|2|act$ive|٣|0")));
            out.println(Json.canonical(Vps.parseStatus("90061|0.15 0.10 0.05|310/1987|3.1G/25G|123456|654321|active|4|1|26.11.9")));
            out.println(Json.canonical(Vps.parseStatus("1|2|3|4|5|6|active|7|8|v1.2;rm")));
        }
        if (mode.equals("vpspanel")) {
            for (String act : new String[]{"update", "restart", "reboot"}) {
                out.print(Vps.panelScript(act));
            }
            String[] u = Vps.parseUpdate("26.11.9|26.12.1");
            out.println(Json.canonical(Json.arr(u[0], u[1], u[2])));
        }
        if (mode.equals("vpswarp")) {
            out.print(Vps.warpExitScript(true));
            out.print(Vps.warpExitScript(false));
            for (String wr : new String[]{"on|104.28.1.2", "off|", "on|<x>"}) {
                try {
                    out.println(Vps.parseWarpExit(wr));
                } catch (Vps.VpsError e) {
                    out.println("err");
                }
            }
            try {
                Vps.parseWarpExit("weird");
                out.println("ok");
            } catch (Vps.VpsError e) {
                out.println("err");
            }
        }
        if (mode.equals("codes")) {
            for (String k : new String[]{"connect", "sub_expire:a", "subalert_traffic_b", "sub_c", "servers", "whitelist", "zzz"}) {
                out.println(k + "=" + Codes.codeFor(k));
            }
            for (Map.Entry<String, String> en : Codes.C.entrySet()) out.println(en.getKey() + ":" + en.getValue());
        }
        if (mode.equals("services")) {
            List<Object> l = new ArrayList<Object>();
            for (Services.Service sv : Services.ALL) l.add(Json.arr(sv.name, new ArrayList<Object>(sv.domains), sv.russian));
            out.println(Json.canonical(Json.arr(l, new ArrayList<Object>(Services.YOUTUBE_DOMAINS), new ArrayList<Object>(Services.DISCORD_DOMAINS),
                    new ArrayList<Object>(Services.STEAM_DOMAINS))));
        }
        if (mode.equals("warp")) {
            byte[] seed = new byte[32];
            for (int i = 0; i < 32; i++) seed[i] = (byte) i;
            out.println(Json.canonical(Json.arr((Object[]) Warp.keypair(seed))));
            byte[] d1 = new byte[8], k1 = new byte[32], d2 = new byte[8];
            for (int i = 0; i < 8; i++) { d1[i] = (byte) i; d2[i] = (byte) (200 + i); }
            for (int i = 0; i < 32; i++) k1[i] = (byte) (100 + i);
            out.println(Warp.quicI1("vk.com", d1, k1));
            out.println(Warp.quicI1("www.google.com", d2, new byte[32]));
            out.println(Warp.dnsI1("yandex.ru", 100));
            out.println(Warp.stunI1(16));
            out.println(Warp.sipI1("www.google.com", 1, 2));
            Map<String, Object> acct = Json.obj("private_key", Warp.keypair(seed)[0], "peer", Warp.PEER_KEY,
                    "v4", "172.16.0.2", "v6", "2606:4700:110:8a36::1");
            Map<String, Object> p1 = Json.obj("endpoint", "162.159.192.1:2408", "jc", 5, "jmin", 20, "jmax", 90, "i1", Warp.DNS_YANDEX_I1);
            Map<String, Object> p2 = Json.obj("endpoint", "188.114.99.1:1701", "jc", 7, "jmin", 11, "jmax", 33, "i1", Warp.stunI1(20));
            String conf = Warp.buildConf(acct, p1);
            out.print(conf);
            String v = Warp.variant(conf, p2);
            out.print(v);
            Map<String, Object> cp = Warp.currentParams(v);
            out.println(cp.get("endpoint") + "|" + cp.get("jc") + "|" + cp.get("jmin") + "|" + cp.get("jmax") + "|" + cp.get("i1"));
            out.println(Json.canonical(Json.arr(Warp.isWarp(conf), Warp.isWarp(conf.replace(Warp.PEER_KEY, "x")))));
            // WARP во встроенном ядре: запись CPS → байты, outbound WireGuard с шумом, конфиг для QR
            final int[] c = {0};
            Warp.Rnd rnd = new Warp.Rnd() {
                @Override
                public int next(int n) {
                    return c[0]++ % n;
                }
            };
            byte[] cb = Warp.cpsBytes("<b 0x0102ff><r 2><rc 3><rd 2><r 4-9><t><c><n>", rnd, 0x01020304L);
            out.println(Warp.toHex(cb, 0, cb.length));
            out.println(Json.canonical(Warp.xrayOutbound(v, "proxy", true, rnd)));
            out.println(Json.canonical(Warp.xrayOutbound(conf, "warp", false, rnd)));
            Map<String, Object> p3 = Json.obj("endpoint", "162.159.195.5:4500", "jc", 4, "jmin", 30, "jmax", 30, "i1", Warp.quicI1("vk.com", d1, k1));
            String big = Warp.buildConf(acct, p3);
            out.print(Warp.shareConf(big));
            out.print(Warp.shareConf("# комментарий\n" + conf));
            out.println(Json.canonical(Warp.xrayOutbound(big, "proxy", true, rnd)));
        }
        if (mode.equals("dht")) {
            Map<String, Object> inner = new LinkedHashMap<String, Object>();
            inner.put("b", -3L);
            Map<String, Object> v = new LinkedHashMap<String, Object>();
            v.put("z", "");
            v.put("m", "ж");
            v.put("a", Arrays.asList((Object) 1L, "x", inner));
            byte[] b = Dht.encode(v);
            out.println(Warp.toHex(b, 0, b.length));
            byte[] seed = new byte[32];
            for (int i = 0; i < 32; i++) seed[i] = (byte) i;
            Dht.Keys keys = new Dht.Keys(seed);
            out.println(Warp.toHex(keys.pub, 0, 32));
            Map<String, Object> head = new LinkedHashMap<String, Object>();
            head.put("p", "abc".getBytes(StandardCharsets.US_ASCII));
            head.put("n", 2L);
            head.put("h", new byte[16]);
            byte[] sig = (byte[]) keys.item("vf1/d0".getBytes(StandardCharsets.US_ASCII), 5, head).get("sig");
            out.println(Warp.toHex(sig, 0, 64));
            byte[] tg = Dht.target(keys.pub, "foobar".getBytes(StandardCharsets.US_ASCII));
            out.println(Warp.toHex(tg, 0, 20));
            byte[] raw = new byte[2000];
            for (int i = 0; i < raw.length; i++) raw[i] = (byte) (i % 251);
            for (Map<String, Object> it : Family.dhtItems(Family.dhtKeys(seed), 1, 7, raw)) {
                byte[] vb = Dht.encode(it.get("v"));
                byte[] sg = (byte[]) it.get("sig");
                out.println(new String((byte[]) it.get("salt"), StandardCharsets.US_ASCII) + " " + it.get("seq") + " "
                        + Warp.toHex(Dht.sha("SHA-1", vb), 0, 20) + " " + Warp.toHex(sg, 0, 64));
            }
            Object back = Dht.decode(b);
            out.println(Warp.toHex(Dht.encode(back), 0, Dht.encode(back).length).equals(Warp.toHex(b, 0, b.length)));
        }
        if (mode.equals("familyseal")) {
            byte[] sec = new byte[32], iv = new byte[16];
            for (int i = 0; i < 32; i++) sec[i] = (byte) i;
            for (int i = 0; i < 16; i++) iv[i] = (byte) (16 + i);
            List<Object> ops = Json.arr(Json.obj("op", "sub_add", "url", "https://example.com/s?x=1", "name", "Мамина подписка"),
                    Json.obj("op", "set", "values", Json.obj("dns_encrypted", true)), Json.obj("op", "method", "method", "server"));
            out.println(Family.makeInvite("Сын", "Мама — телефон", sec));
            out.println(Family.seal(sec, 0, 7, Json.obj("t", "cmd", "at", 1, "exp", 9999999999L, "from", "Сын", "ops", ops), iv));
            out.println(Family.seal(sec, 1, 3, Json.obj("t", "report", "at", 2, "exp", 9999999999L, "snap",
                    Json.obj("app", "pc", "subs", Json.arr()), "results", Json.arr()), null));
        }
        if (mode.equals("familyopen")) {
            byte[] sec = new byte[32];
            for (int i = 0; i < 32; i++) sec[i] = (byte) i;
            for (String fl : famIn.toString().split("\n")) {
                fl = fl.trim();
                if (fl.isEmpty()) continue;
                Map<String, Object> inv = Family.parseInvite(fl);
                if (inv != null) {
                    byte[] s2 = (byte[]) inv.get("secret");
                    out.println("invite " + inv.get("helper") + " " + inv.get("device") + " " + Warp.toHex(s2, 0, 32) + " " + Family.pairId(s2));
                    continue;
                }
                Map<String, Object> pk = Family.peek(fl);
                Map<String, Object> pl = Family.open(sec, (byte[]) pk.get("raw"));
                long dir = Json.num(pk, "direction", 0);
                out.println("packet " + Json.str(pk, "pair") + " " + dir + " " + Json.num(pk, "seq", 0) + " " + Json.canonical(pl) + " "
                        + (dir == 0 ? Json.canonical(Family.summary(Family.checkOps(pl.get("ops")))) : ""));
            }
        }
        if (mode.equals("vpslinks")) {
            out.println(Json.canonical(Vps.makeLinks("203.0.113.10", "11111111-2222-3333-4444-555555555555|" +
                "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde|0123abcd|a1b2c3d4e5f6", "Мой сервер")));
        }
    }
}
