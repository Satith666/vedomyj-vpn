package com.pultvpn.app.core;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 1.39.4: память о своих серверах для входа по SSH. При первом входе телефон запоминает отпечаток ключа сервера,
 * дальше пускает пароль только к серверу с тем же ключом — иначе тот, кто встал между телефоном и сервером,
 * получил бы пароль root. На компьютере то же делает сам ssh (known_hosts).
 */
public final class HostKeys {
    public static final String NEW = "new";
    public static final String SAME = "same";
    public static final String CHANGED = "changed";
    private static final int MAX = 200;

    private final File file;

    public HostKeys(File file) {
        this.file = file;
    }

    /** Отпечаток ключа: SHA-256 от ключа в том виде, в каком его прислал сервер. */
    public static String fingerprint(byte[] key) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(key == null ? new byte[0] : key);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Имя сервера в памяти: «адрес» для порта 22, иначе «[адрес]:порт» (как пишет ssh). */
    public static String name(String host, int port) {
        String h = host == null ? "" : host.trim().toLowerCase();
        return port == 22 ? h : "[" + h + "]:" + port;
    }

    /** NEW — сервер видим впервые (запомнили), SAME — ключ тот же, CHANGED — другой (ничего не меняем). */
    public synchronized String check(String name, byte[] key) {
        Map<String, Object> all = load();
        String got = fingerprint(key);
        Object known = all.get(name);
        if (known == null) {
            if (all.size() >= MAX) {
                all.remove(all.keySet().iterator().next());
            }
            all.put(name, got);
            save(all);
            return NEW;
        }
        return got.equals(String.valueOf(known)) ? SAME : CHANGED;
    }

    /** Сервер убрали из списка: его могли переустановить — в следующий раз ключ запомнится заново. */
    public synchronized void forget(String host, int port) {
        Map<String, Object> all = load();
        if (all.remove(name(host, port)) != null) {
            save(all);
        }
    }

    private Map<String, Object> load() {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        try {
            if (file.isFile()) {
                String text = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
                Map<String, Object> m = Json.parseObject(text);
                if (m != null) {
                    for (Map.Entry<String, Object> e : m.entrySet()) {
                        if (e.getValue() instanceof String && ((String) e.getValue()).matches("[0-9a-f]{64}")) {
                            out.put(e.getKey(), e.getValue());
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // файл испорчен — начинаем память заново
        }
        return out;
    }

    private void save(Map<String, Object> all) {
        try {
            File tmp = new File(file.getPath() + ".tmp");
            FileOutputStream os = new FileOutputStream(tmp);
            try {
                os.write(Json.write(all).getBytes(StandardCharsets.UTF_8));
            } finally {
                os.close();
            }
            if (!tmp.renameTo(file)) {
                file.delete();
                tmp.renameTo(file);
            }
        } catch (Exception ignored) {
            // не записалось — в следующий раз запомним снова
        }
    }
}
