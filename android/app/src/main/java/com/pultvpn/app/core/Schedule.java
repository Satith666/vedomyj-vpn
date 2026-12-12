package com.pultvpn.app.core;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * 1.38 (Android 1.36): «Расписание» и «Стук в дверь» — так же, как pult/schedule.py (сверка — coretest, режим sched).
 * Секрет расписания приходит с компьютера (файл настроек «со своими серверами»). Ссылки дня программа собирает сама,
 * перед подключением стучит (сокеты приложения идут мимо VPN: оно исключено из своего туннеля).
 */
public final class Schedule {
    public static final long DAY_SHIFT = 3600;
    public static final String NAME = "Расписание";
    static final int KNOCK_LEN = 41;
    public static final long KNOCK_EVERY = 2 * 3600;
    static final Pattern RX_KEY = Pattern.compile("[0-9a-f]{64}");
    static final Pattern RX_NATIVE = Pattern.compile("^mlkem768x25519plus\\.native\\.([a-z0-9]+)\\.([A-Za-z0-9_-]{20,})$");

    private Schedule() {
    }

    public static long dayOf(long unixSeconds) {
        return Math.floorDiv(unixSeconds - DAY_SHIFT, 86400L);
    }

    public static int slot(long day) {
        return (int) Math.floorMod(day, 3L);
    }

    public static byte[] key(String hex) {
        if (hex == null || !RX_KEY.matcher(hex).matches()) {
            throw new IllegalArgumentException("schedule key");
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    public static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Поток чисел из секрета: HMAC-SHA256(ключ, «метка:счётчик»), по 4 байта, без перекоса. */
    public static final class Drbg implements Warp.Rnd {
        final byte[] key;
        final byte[] label;
        int n;
        byte[] buf = new byte[0];

        public Drbg(byte[] key, String label) {
            this.key = key;
            this.label = label.getBytes(StandardCharsets.UTF_8);
        }

        byte[] take(int k) {
            while (buf.length < k) {
                byte[] add = hmac(key, (new String(label, StandardCharsets.UTF_8) + ":" + n).getBytes(StandardCharsets.UTF_8));
                n++;
                byte[] nb = new byte[buf.length + add.length];
                System.arraycopy(buf, 0, nb, 0, buf.length);
                System.arraycopy(add, 0, nb, buf.length, add.length);
                buf = nb;
            }
            byte[] out = new byte[k];
            System.arraycopy(buf, 0, out, 0, k);
            byte[] rest = new byte[buf.length - k];
            System.arraycopy(buf, k, rest, 0, rest.length);
            buf = rest;
            return out;
        }

        @Override
        public int next(int bound) {
            if (bound <= 0) {
                throw new IllegalArgumentException("rnd");
            }
            long limit = (1L << 32) / bound * bound;
            while (true) {
                long x = ByteBuffer.wrap(take(4)).getInt() & 0xffffffffL;
                if (x < limit) {
                    return (int) (x % bound);
                }
            }
        }
    }

    public static Map<String, Object> dialectFor(String keyHex, long day) {
        return Dialect.make(new Drbg(key(keyHex), "vedomyj-dialect:" + day));
    }

    public static byte[] knockKey(String keyHex) {
        return hmac(key(keyHex), "vedomyj-knock".getBytes(StandardCharsets.UTF_8));
    }

    public static String encFor(String nativeKey, String pad) {
        Matcher m = RX_NATIVE.matcher(nativeKey == null ? "" : nativeKey);
        if (!m.matches()) {
            throw new IllegalArgumentException("vless key");
        }
        return "mlkem768x25519plus.random." + m.group(1) + "." + pad + "." + m.group(2);
    }

    public static long effectiveDay(Map<String, Object> s, long now) {
        long d = dayOf(now);
        Object u = s.get("until");
        long until = u instanceof Number ? ((Number) u).longValue() : d;
        return Math.min(d, until);
    }

    static int port(Map<String, Object> s, int slot, int i) {
        List<Object> ports = Json.list(s, "ports");
        Object row = ports.get(slot);
        return ((Number) ((List<?>) row).get(i)).intValue();
    }

    /** Ссылки дня: TCP, HTTP, UDP на портах слота дня. */
    public static List<String> linksFor(Map<String, Object> s, String host, String name, long day) throws Vps.VpsError {
        Map<String, Object> dial = dialectFor((String) s.get("key"), day);
        int sl = slot(day);
        String enc = encFor((String) s.get("enc"), (String) dial.get("encPad"));
        String uid = (String) s.get("uid");
        String pw = (String) s.get("pw");
        String base = name + " · " + NAME;
        List<String> out = new ArrayList<String>();
        out.add(Vps.makeProtoLink(host, port(s, sl, 0), uid, enc, dial, pw, base));
        out.add(Vps.makeProtoHttpLink(host, port(s, sl, 1), uid, enc, dial, base + Dialect.kindName("http")));
        out.add(Vps.makeProtoUdpLink(host, port(s, sl, 2), uid, enc, dial, pw, base + Dialect.kindName("udp"), 0));
        return out;
    }

    public static byte[] knockPacket(String keyHex, long ts, byte[] nonce) {
        ByteBuffer b = ByteBuffer.allocate(25);
        b.put((byte) 1);
        b.putLong(ts);
        b.put(nonce);
        byte[] body = b.array();
        byte[] mac = hmac(knockKey(keyHex), body);
        byte[] out = new byte[KNOCK_LEN];
        System.arraycopy(body, 0, out, 0, 25);
        System.arraycopy(mac, 0, out, 25, 16);
        return out;
    }

    /** Постучать (три одинаковых пакета: UDP может потерять один). Сеть — в фоне, не в потоке окна. */
    public static boolean knock(String host, int kp, String keyHex) {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        byte[] pkt = knockPacket(keyHex, System.currentTimeMillis() / 1000L, nonce);
        try (DatagramSocket s = new DatagramSocket()) {
            InetAddress a = InetAddress.getByName(host);
            for (int i = 0; i < 3; i++) {
                s.send(new DatagramPacket(pkt, pkt.length, a, kp));
                Thread.sleep(50);
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
